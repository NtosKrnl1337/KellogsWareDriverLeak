#pragma once
#include <ntifs.h>
#include <ntddmou.h>

extern POBJECT_TYPE* g_IoDriverObjectType;

extern "C" NTSTATUS NTAPI ObReferenceObjectByName(
    _In_     PUNICODE_STRING  ObjectName,
    _In_     ULONG            Attributes,
    _In_opt_ PACCESS_STATE    AccessState,
    _In_opt_ ACCESS_MASK      DesiredAccess,
    _In_     POBJECT_TYPE     ObjectType,
    _In_     KPROCESSOR_MODE  AccessMode,
    _Inout_opt_ PVOID         ParseContext,
    _Out_    PVOID*           Object
);

typedef VOID(*MouseClassServiceCallback)(
    PDEVICE_OBJECT,
    PMOUSE_INPUT_DATA,
    PMOUSE_INPUT_DATA,
    PULONG
);

typedef struct _MOUSE_OBJECT {
    PDEVICE_OBJECT            mouse_device;
    MouseClassServiceCallback service_callback;
} MOUSE_OBJECT;

namespace IPTCommunication
{
    static MOUSE_OBJECT g_mouse_obj = { nullptr, nullptr };

    _declspec(noinline) NTSTATUS GetMouseIPT(MOUSE_OBJECT* mo);  // forward decl — defined below

    // x64 IRQL via CR8 — raise to DISPATCH_LEVEL synchronously per-call so EVERY
    // mouse_event from usermode hits the class service callback. The DPC-queue
    // approach loses events because KeInsertQueueDpc returns FALSE when the DPC
    // is already queued and overwrites context with later deltas before the DPC
    // gets to read them — aimbot ends up injecting a fraction of intended motion.
    static __forceinline KIRQL raise_to_dispatch()
    {
        KIRQL old = (KIRQL)__readcr8();
        if (old < DISPATCH_LEVEL)
            __writecr8(DISPATCH_LEVEL);
        return old;
    }

    static __forceinline void lower_irql_to(KIRQL old)
    {
        __writecr8(old);
    }

    // Kept for backwards-compat with entrypoint.cpp's call site — no DPC needed now.
    static void InitIPTDpc() {}

    // Scan one driver's device-extension chain for CONNECT_DATA pointing into mouclass.
    // Limit raised to 512 slots (4 KB) to cover larger extensions on newer Windows builds.
    static bool ScanDriverDevices(
        PDRIVER_OBJECT srcObj,
        PDRIVER_OBJECT classObj,
        MOUSE_OBJECT*  mo)
    {
        for (PDEVICE_OBJECT dev = srcObj->DeviceObject;
             dev && !mo->service_callback;
             dev = dev->NextDevice)
        {
            PULONG_PTR ext = (PULONG_PTR)dev->DeviceExtension;
            if (!ext) continue;

            __try
            {
                for (ULONG_PTR i = 0; i + 1 < 512 && !mo->service_callback; i++)
                {
                    for (PDEVICE_OBJECT classDev = classObj->DeviceObject;
                         classDev;
                         classDev = classDev->NextDevice)
                    {
                        if (ext[i] != (ULONG_PTR)classDev)
                            continue;

                        ULONG_PTR cb = ext[i + 1];
                        if (cb > 0xFFFF000000000000ULL)
                        {
                            mo->mouse_device     = classDev;
                            mo->service_callback = (MouseClassServiceCallback)cb;
                        }
                        break;
                    }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }

        return mo->service_callback != nullptr;
    }

    _declspec(noinline) NTSTATUS GetMouseIPT(MOUSE_OBJECT* mo)
    {
        SPOOF_FUNC;

        if (!g_IoDriverObjectType || !*g_IoDriverObjectType)
            return STATUS_UNSUCCESSFUL;

        POBJECT_TYPE drvType = *g_IoDriverObjectType;

        // mouclass is needed for both USB and PS/2 paths
        wchar_t classPath[] = L"\\Driver\\MouClass";
        UNICODE_STRING classStr = {
            sizeof(classPath) - sizeof(wchar_t),
            sizeof(classPath),
            classPath
        };
        PDRIVER_OBJECT classObj = nullptr;
        NTSTATUS st = imports(ObReferenceObjectByName)(
            &classStr, OBJ_CASE_INSENSITIVE, nullptr, 0,
            drvType, KernelMode, nullptr, (PVOID*)&classObj);
        if (!NT_SUCCESS(st) || !classObj)
            return STATUS_UNSUCCESSFUL;

        // Primary: USB / Bluetooth via MouHID
        {
            wchar_t hidPath[] = L"\\Driver\\MouHID";
            UNICODE_STRING hidStr = {
                sizeof(hidPath) - sizeof(wchar_t),
                sizeof(hidPath),
                hidPath
            };
            PDRIVER_OBJECT hidObj = nullptr;
            if (NT_SUCCESS(imports(ObReferenceObjectByName)(
                    &hidStr, OBJ_CASE_INSENSITIVE, nullptr, 0,
                    drvType, KernelMode, nullptr, (PVOID*)&hidObj)) && hidObj)
            {
                ScanDriverDevices(hidObj, classObj, mo);
                imports(ObfDereferenceObject)(hidObj);
            }
        }

        // Fallback: PS/2 via i8042prt
        if (!mo->service_callback)
        {
            wchar_t ps2Path[] = L"\\Driver\\i8042prt";
            UNICODE_STRING ps2Str = {
                sizeof(ps2Path) - sizeof(wchar_t),
                sizeof(ps2Path),
                ps2Path
            };
            PDRIVER_OBJECT ps2Obj = nullptr;
            if (NT_SUCCESS(imports(ObReferenceObjectByName)(
                    &ps2Str, OBJ_CASE_INSENSITIVE, nullptr, 0,
                    drvType, KernelMode, nullptr, (PVOID*)&ps2Obj)) && ps2Obj)
            {
                ScanDriverDevices(ps2Obj, classObj, mo);
                imports(ObfDereferenceObject)(ps2Obj);
            }
        }

        if (!mo->mouse_device && classObj->DeviceObject)
            mo->mouse_device = classObj->DeviceObject;

        imports(ObfDereferenceObject)(classObj);

        return (mo->service_callback && mo->mouse_device)
            ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    }

    _declspec(noinline) void IPTEvent(long x, long y, unsigned short button_flags, ULONG extra_info)
    {
        SPOOF_FUNC;
        // We are at PASSIVE_LEVEL here (called from IOCTL handler).
        // Resolve g_mouse_obj NOW because ObReferenceObjectByName requires IRQL <= APC_LEVEL.
        /*if (!g_mouse_obj.service_callback || !g_mouse_obj.mouse_device)
        {
            if (!NT_SUCCESS(GetMouseIPT(&g_mouse_obj))) return;
        }*/

        ULONG consumed = 0;
        MOUSE_INPUT_DATA mid = {};
        mid.LastX       = x;
        mid.LastY       = y;
        mid.ButtonFlags = button_flags;
        mid.ExtraInformation = extra_info;
        // Raise IRQL synchronously and inject — every call delivers one packet to MouClass,
        // which generates WM_MOUSEMOVE + WM_INPUT (raw input) for the focused window.
        KIRQL oldIrql = raise_to_dispatch();
        __try {
            g_mouse_obj.service_callback(g_mouse_obj.mouse_device, &mid, &mid + 1, &consumed);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            g_mouse_obj = { nullptr, nullptr };
        }
        lower_irql_to(oldIrql);
    }
}
