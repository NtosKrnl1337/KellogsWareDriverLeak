#pragma once
#include <ntifs.h>

namespace request
{
    auto ReadPhysicalMemory(uintptr_t address, PVOID buffer, size_t size, size_t* bytes) -> NTSTATUS
    {
        SPOOF_FUNC;

        MM_COPY_ADDRESS target_address = { 0 };
        target_address.PhysicalAddress.QuadPart = address;

        // MmCopyMemory @ 0x1824b2c30
        return imports(MmCopyMemory)(buffer, target_address, size, MM_COPY_MEMORY_PHYSICAL, bytes);
    }

    auto translate_linear(uintptr_t directory_base, uintptr_t address) -> uintptr_t
    {
        SPOOF_FUNC;

        directory_base &= ~0xf;
        auto virt_addr = address & ~(~0ul << 12);
        auto pte = ((address >> 12) & (0x1ffll));
        auto pt = ((address >> 21) & (0x1ffll));
        auto pd = ((address >> 30) & (0x1ffll));
        auto pdp = ((address >> 39) & (0x1ffll));
        auto p_mask = ((~0xfull << 8) & 0xfffffffffull);

        size_t readsize = 0;
        uintptr_t pdpe = 0;

        ReadPhysicalMemory(directory_base + 8 * pdp, &pdpe, sizeof(pdpe), &readsize);
        if (~pdpe & 1)
            return 0;

        uintptr_t pde = 0;
        ReadPhysicalMemory((pdpe & p_mask) + 8 * pd, &pde, sizeof(pde), &readsize);
        if (~pde & 1)
            return 0;

        // 1GB large page
        if (pde & 0x80)
            return (pde & (~0ull << 42 >> 12)) + (address & ~(~0ull << 30));

        uintptr_t pteAddr = 0;
        ReadPhysicalMemory((pde & p_mask) + 8 * pt, &pteAddr, sizeof(pteAddr), &readsize);
        if (~pteAddr & 1)
            return 0;

        // 2MB large page
        if (pteAddr & 0x80)
            return (pteAddr & p_mask) + (address & ~(~0ull << 21));

        address = 0;
        ReadPhysicalMemory((pteAddr & p_mask) + 8 * pte, &address, sizeof(address), &readsize);
        address &= p_mask;

        if (!address)
            return 0;

        return address + virt_addr;
    }

    auto find_min(INT32 g, SIZE_T f) -> ULONG64
    {
        SPOOF_FUNC;
        return static_cast<ULONG64>((g < static_cast<INT32>(f)) ? g : f);
    }

    auto translate_address(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;
        translate_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(translate_invoke)))
            return driver::status::FSC;

        if (!data.virtual_address || !data.directory_base)
            return driver::status::FSC;

        auto physical_address = translate_linear(data.directory_base, data.virtual_address);
        if (!physical_address)
            return driver::status::FSC;

        reinterpret_cast<translate_invoke*>(request->data)->physical_address = reinterpret_cast<void*>(physical_address);
        return driver::status::SUCCESS;
    }

    auto mm_copy_kernel(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;
        read_kernel_invoke data = { 0 };
        size_t bytes = 0;
        if (!modules::safe_copy(&data, request->data, sizeof(read_kernel_invoke)))
            return driver::status::FSC;
        if (!NT_SUCCESS(ReadPhysicalMemory(data.address, data.buffer, data.size, &bytes)))
            return driver::status::FSC;
        return driver::status::SUCCESS;
    }

    auto get_dtb(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;

        dtb_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(dtb_invoke)))
            return driver::status::FSC;

        if (!data.pid)
            return driver::status::FSC;

        PEPROCESS process = nullptr;
        NTSTATUS result = imports(PsLookupProcessByProcessId)(reinterpret_cast<HANDLE>(data.pid), &process);

        if (!NT_SUCCESS(result) || !process)
            return driver::status::FSC;

        KAPC_STATE apc{};
        imports(KeStackAttachProcess)(process, &apc);
        data.dtb = __readcr3();
        imports(KeUnstackDetachProcess)(&apc);

        imports(ObfDereferenceObject)(process);

        if (!data.dtb)
            return driver::status::FSC;

        // Direct write — no MmCopyVirtualMemory, no hook surface
        __try {
            reinterpret_cast<dtb_invoke*>(request->data)->dtb = data.dtb;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { return driver::status::FSC; }

        return driver::status::SUCCESS;
    }
    // ObfDereferenceObject (ObDereferenceObjectDeferDelete @ 0x1824b2d98)
    // MmCopyMemory @ 0x1824b2c30
    _declspec(noinline) driver::status read_memory(invoke_data* request)
    {
        SPOOF_FUNC;

        read_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(read_invoke)))
            return driver::status::FSC;

        if (!data.address || !data.pid || !data.buffer || !data.size || data.address >= 0x7FFFFFFFFFFF)
            return driver::status::FSC;

        PEPROCESS process = nullptr;
        // PsLookupProcessByProcessId @ 0x1824b2e90
        if (!NT_SUCCESS(imports(PsLookupProcessByProcessId)(reinterpret_cast<HANDLE>(data.pid), &process)))
            return driver::status::FSC;

        uintptr_t process_dtb = data.dtb;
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
                //ObfDereferenceObject(ObDereferenceObjectDeferDelete @ 0x1824b2d98)
                imports(ObfDereferenceObject)(process);
                return driver::status::FSC;
            }
        }
        PVOID kernel_buffer = imports(ExAllocatePool)(NonPagedPool, data.size);
        if (!kernel_buffer)
        {
            //ObfDereferenceObject(ObDereferenceObjectDeferDelete @ 0x1824b2d98)
            imports(ObfDereferenceObject)(process);
            return driver::status::FSC;
        }

        SIZE_T total_read = 0;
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

            size_t bytes_read = 0;
            NTSTATUS status = ReadPhysicalMemory(physical_address, reinterpret_cast<PVOID>(reinterpret_cast<ULONG64>(kernel_buffer) + total_read), chunk_size, &bytes_read);

            if (!NT_SUCCESS(status) || bytes_read != chunk_size)
            {
                final_status = STATUS_UNSUCCESSFUL;
                break;
            }
            total_read += chunk_size;
            remaining -= chunk_size;
            current_address += chunk_size;
        }
        if (NT_SUCCESS(final_status) && total_read == data.size)
        {
            __try {
                custom_Memcpy(data.buffer, kernel_buffer, (UINT)total_read);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) { final_status = STATUS_ACCESS_VIOLATION; }
        }
        imports(ExFreePool)(kernel_buffer);
        //ObfDereferenceObject(ObDereferenceObjectDeferDelete @ 0x1824b2d98)
        imports(ObfDereferenceObject)(process);
        return NT_SUCCESS(final_status) ? driver::status::SUCCESS : driver::status::FSC;
    }
}