#pragma once
#include <ntifs.h>

namespace request
{
    auto WritePhysicalMemory(PVOID target_address, PVOID buffer, SIZE_T size, SIZE_T* bytes_written) -> NTSTATUS
    {
        SPOOF_FUNC;

        if (!target_address || !buffer || !size || !bytes_written)
            return STATUS_INVALID_PARAMETER;

        PHYSICAL_ADDRESS physical_address = { 0 };
        physical_address.QuadPart = reinterpret_cast<LONGLONG>(target_address);

        // MmMapIoSpaceEx @ 0x1824b2c68
        PVOID mapped_memory = imports(MmMapIoSpaceEx)(physical_address, size, PAGE_READWRITE);
        if (!mapped_memory)
            return STATUS_INSUFFICIENT_RESOURCES;

        custom_Memcpy(mapped_memory, buffer, size);
        *bytes_written = size;

        // MmUnmapIoSpace @ 0x1824b2c80
        imports(MmUnmapIoSpace)(mapped_memory, size);
        return STATUS_SUCCESS;
    }

    _declspec(noinline) NTSTATUS WriteMemory(invoke_data* request)
    {
        SPOOF_FUNC;

        write_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(write_invoke)))
            return driver::status::FSC;

        if (!data.address || !data.pid || !data.buffer || !data.size || data.address >= 0x7FFFFFFFFFFF)
            return driver::status::FSC;

        PEPROCESS process = nullptr;
        // PsLookupProcessByProcessId @ 0x1824b2e90
        if (!NT_SUCCESS(imports(PsLookupProcessByProcessId)(reinterpret_cast<HANDLE>(data.pid), &process)))
            return driver::status::FSC;

        uintptr_t process_dtb = data.directory_table;
        if (!process_dtb)
        {
            // Version-independent CR3 extraction via process context attach.
            // Replaces hardcoded EPROCESS +0x28/+0x388 offsets that break on new builds.
            KAPC_STATE apc{};
            imports(KeStackAttachProcess)(process, &apc);
            process_dtb = __readcr3();
            imports(KeUnstackDetachProcess)(&apc);

            if (!process_dtb)
            {
                // ObfDereferenceObject (ObDereferenceObjectDeferDelete @ 0x1824b2d98)
                imports(ObfDereferenceObject)(process);
                return driver::status::FSC;
            }
        }
        // ExAllocatePool (ExAllocatePoolWithTag @ 0x1824b2a98)
        PVOID kernel_buffer = imports(ExAllocatePool)(NonPagedPool, data.size);
        if (!kernel_buffer)
        {
            // ObfDereferenceObject (ObDereferenceObjectDeferDelete @ 0x1824b2d98)
            imports(ObfDereferenceObject)(process);
            return driver::status::FSC;
        }
        if (!modules::safe_copy(kernel_buffer, data.buffer, data.size))
        {
            // ExFreePool (ExFreePoolWithTag @ 0x1824b2aa8)
            imports(ExFreePool)(kernel_buffer);
            // ObfDereferenceObject (ObDereferenceObjectDeferDelete @ 0x1824b2d98)
            imports(ObfDereferenceObject)(process);
            return driver::status::FSC;
        }
        SIZE_T total_written = 0;
        SIZE_T remaining = data.size;
        ULONG64 current_address = data.address;
        NTSTATUS final_status = STATUS_SUCCESS;

        while (remaining > 0)
        {
            INT64 physical_address = translate_linear(process_dtb, current_address);
            if (!physical_address)
            {
                final_status = STATUS_UNSUCCESSFUL;
                break;
            }

            ULONG64 page_offset = physical_address & 0xFFF;
            SIZE_T chunk_size = find_min(PAGE_SIZE - page_offset, remaining);

            SIZE_T bytes_written = 0;
            NTSTATUS status = WritePhysicalMemory(reinterpret_cast<PVOID>(physical_address), reinterpret_cast<PVOID>(reinterpret_cast<ULONG64>(kernel_buffer) + total_written), chunk_size, &bytes_written);

            if (!NT_SUCCESS(status) || bytes_written != chunk_size)
            {
                final_status = STATUS_UNSUCCESSFUL;
                break;
            }
            total_written += chunk_size;
            remaining -= chunk_size;
            current_address += chunk_size;
        }
        // ExFreePool (ExFreePoolWithTag @ 0x1824b2aa8)
        imports(ExFreePool)(kernel_buffer);
        // ObfDereferenceObject (ObDereferenceObjectDeferDelete @ 0x1824b2d98)
        imports(ObfDereferenceObject)(process);
        return NT_SUCCESS(final_status) ? driver::status::SUCCESS : driver::status::FSC;
    }
}