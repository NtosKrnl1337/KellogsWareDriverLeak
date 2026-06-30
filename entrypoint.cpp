#ifndef ENTRYPOINT_CPP
#define ENTRYPOINT_CPP
#define debug false

#include <ntifs.h>
#include <windef.h>
#include <cstdint>
#include <intrin.h>
#include <ntimage.h>

#include "kernel/xor.h"
#include "kernel/structures.hpp"
#include "driver/imports.h"

#include "driver/communication/interface.h"

#include "driver/modules.h"
#include "kernel/utils.h"
#include "kernel/cr3.h"
#include "kernel/traces.h"

#include "requests/modulebase.cpp"
#include "requests/readmemory.cpp"
#include "requests/writememory.cpp"
#include <ntddmou.h>
#include "driver/mouse.h"
#include "driver/invoked.h"

POBJECT_TYPE* g_IoDriverObjectType = nullptr;
UNICODE_STRING g_device_name = { 0 };
UNICODE_STRING g_dos_device_name = { 0 };

#pragma comment(linker, "/ENTRY:Entry")

NTSTATUS DriverInitialize(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path);

void DriverUnload(PDRIVER_OBJECT drv_obj)
{
    UNREFERENCED_PARAMETER(drv_obj);

    if (g_dos_device_name.Buffer)
    {
        imports(IoDeleteSymbolicLink)(&g_dos_device_name);
        imports(ExFreePool)(g_dos_device_name.Buffer);
        g_dos_device_name.Buffer = nullptr;
    }

    if (drv_obj->DeviceObject)
        imports(IoDeleteDevice)(drv_obj->DeviceObject);

    if (g_device_name.Buffer)
    {
        imports(ExFreePool)(g_device_name.Buffer);
        g_device_name.Buffer = nullptr;
    }
}

_declspec(noinline) auto INITCALL() -> driver::status
{
    if (!globals::io_create_driver)
        return driver::status::FSC;

    const auto result = globals::io_create_driver(nullptr, &DriverInitialize);

    if (!NT_SUCCESS(result))
        return driver::status::FSC;
    return driver::status::SUCCESS;
}

NTSTATUS DriverInitialize(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);

    if (!driver_obj)
        return STATUS_INVALID_PARAMETER;

    g_device_name = concatenate_strings(L"\\Device\\", _(DEVICE_NAME));
    g_dos_device_name = concatenate_strings(L"\\??\\", _(DOS_NAME));

    PDEVICE_OBJECT device_obj = nullptr;
    NTSTATUS status = imports(IoCreateDevice)(driver_obj, 0, &g_device_name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &device_obj);

    if (!NT_SUCCESS(status))
    {
        if (g_device_name.Buffer)
            imports(ExFreePool)(g_device_name.Buffer);
        if (g_dos_device_name.Buffer)
            imports(ExFreePool)(g_dos_device_name.Buffer);
        return status;
    }

    SetFlag(driver_obj->Flags, DO_BUFFERED_IO);

    driver_obj->MajorFunction[IRP_MJ_CREATE] = reinterpret_cast<PDRIVER_DISPATCH>(&IOP::io_close);
    driver_obj->MajorFunction[IRP_MJ_CLOSE] = reinterpret_cast<PDRIVER_DISPATCH>(&IOP::io_close);
    driver_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = reinterpret_cast<PDRIVER_DISPATCH>(&IOP::io_dispatch);
    driver_obj->DriverUnload = &DriverUnload;

    ClearFlag(device_obj->Flags, DO_DIRECT_IO);
    ClearFlag(device_obj->Flags, DO_DEVICE_INITIALIZING);

    status = imports(IoCreateSymbolicLink)(&g_dos_device_name, &g_device_name);
    if (!NT_SUCCESS(status))
    {
        imports(IoDeleteDevice)(device_obj);
        if (g_device_name.Buffer)
            imports(ExFreePool)(g_device_name.Buffer);
        if (g_dos_device_name.Buffer)
            imports(ExFreePool)(g_dos_device_name.Buffer);
        return status;
    }

    IPTCommunication::InitIPTDpc();
    return STATUS_SUCCESS;
}

extern "C" NTSTATUS Entry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);
    UNREFERENCED_PARAMETER(driver_obj);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_UNSUCCESSFUL;

    globals::ntos_image_base = modules::get_ntos_base_address();
    if (!globals::ntos_image_base)
        return STATUS_UNSUCCESSFUL;

    g_IoDriverObjectType = reinterpret_cast<POBJECT_TYPE*>(
        modules::get_kernel_export(globals::ntos_image_base, _("IoDriverObjectType")));

    auto io_create_driver_t = reinterpret_cast<void*>(modules::get_kernel_export(globals::ntos_image_base, _("IoCreateDriver")));

    if (!io_create_driver_t)
        return STATUS_UNSUCCESSFUL;

    *reinterpret_cast<void**>(&globals::io_create_driver) = io_create_driver_t;

    if (INITCALL() != driver::status::SUCCESS)
        return STATUS_UNSUCCESSFUL;

    return STATUS_SUCCESS;
}

#endif