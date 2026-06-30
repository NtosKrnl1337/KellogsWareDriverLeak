#pragma once
#include "mouse.h"

namespace IOP
{
    auto io_dispatch(   PDEVICE_OBJECT device_object, IRP* irp) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER(device_object);

        PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
        ULONG ioctl  = stack->Parameters.DeviceIoControl.IoControlCode;
        ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;

        irp->IoStatus.Status      = STATUS_SUCCESS;
        irp->IoStatus.Information = 0;

        if (!g_mouse_obj.service_callback || !g_mouse_obj.mouse_device)
        {
            if (!NT_SUCCESS(GetMouseIPT(&g_mouse_obj))) return;
        }

        // Trace cleanup has its own IOCTL — data is handle_information, not invoke_data
        if (ioctl == CLEAR_TRACE_IOCTL)
        {
            if (!irp->AssociatedIrp.SystemBuffer || in_len < sizeof(handle_information))
            {
                irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
            }
            else
            {
                auto* info = reinterpret_cast<handle_information*>(irp->AssociatedIrp.SystemBuffer);
                traces::clean_traces(info->name, info->stamp);
                irp->IoStatus.Information = sizeof(handle_information);
            }
            imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);
            return irp->IoStatus.Status;
        }

        // All other IOCTLs (LITHIUM_IOCTL, MOUSE_CALLBACK_IOCTL routed here too)
        // dispatch on buffer->code exactly like the original
        auto buffer = reinterpret_cast<invoke_data*>(irp->AssociatedIrp.SystemBuffer);

        if (!buffer || in_len < sizeof(invoke_data))
        {
            irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
            imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);
            return STATUS_INVALID_PARAMETER;
        }

        switch (buffer->code)
        {
        case invoke_base:
            if (request::get_module_base(buffer) != driver::status::SUCCESS)
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            break;
        case invoke_read:
            if (request::read_memory(buffer) != driver::status::SUCCESS)
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            break;
        case invoke_write:
            if (request::WriteMemory(buffer) != driver::status::SUCCESS)
            {
                print_dbg(_(" [dispatch] -> write failed\n"));
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            }
            break;
        case invoke_read_kernel:
            if (request::mm_copy_kernel(buffer) != driver::status::SUCCESS)
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            break;
        case invoke_translate:
            if (request::translate_address(buffer) != driver::status::SUCCESS)
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            break;
        case invoke_dtb:
            if (request::get_dtb(buffer) != driver::status::SUCCESS)
                irp->IoStatus.Status = STATUS_UNSUCCESSFUL;
            break;
        case invoke_mouse:
        {
            if (!buffer->data) break;
            mouse_invoke mi = { 0 };
            if (modules::safe_copy(&mi, buffer->data, sizeof(mouse_invoke)))
                IPTCommunication::IPTEvent(mi.x, mi.y, mi.button_flags, mi.ExtraInformation);
            break;
        }
        default:
            print_dbg(_(" [dispatch] -> unknown request code: %d\n"), buffer->code);
            irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (irp->IoStatus.Status != STATUS_UNSUCCESSFUL &&
            irp->IoStatus.Status != STATUS_INVALID_PARAMETER)
        {
            irp->IoStatus.Status = STATUS_SUCCESS;
        }

        imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);
        return irp->IoStatus.Status;
    }

    auto io_close(
        PDEVICE_OBJECT device_object,
        IRP* irp) -> long
    {
        UNREFERENCED_PARAMETER(device_object);

        irp->IoStatus.Status      = STATUS_SUCCESS;
        irp->IoStatus.Information = 0;
        imports(IofCompleteRequest)(irp, IO_NO_INCREMENT);

        return STATUS_SUCCESS;
    }
}
