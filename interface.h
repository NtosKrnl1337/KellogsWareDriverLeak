#pragma once

#define DEVICE_NAME L"RealTekHDAudioCtrl"
#define DOS_NAME    L"RealTekHDAudioCtrl"

#define LITHIUM_IOCTL        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x8A2,  METHOD_BUFFERED, FILE_ANY_ACCESS)
#define MOUSE_CALLBACK_IOCTL CTL_CODE(FILE_DEVICE_UNKNOWN, 0x3C4F, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)
#define CLEAR_TRACE_IOCTL    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x5B71, METHOD_BUFFERED, FILE_SPECIAL_ACCESS)

typedef enum _requests
{
    invoke_start,
    invoke_base,
    invoke_read,
    invoke_write,
    invoke_success,
    invoke_unique,
    invoke_translate,
    invoke_read_kernel,
    invoke_dtb,
    invoke_protect_virtual,
    invoke_hide_process,
    invoke_unhide_process,
    invoke_mouse
} requests, * prequests;

typedef struct _read_invoke {
    uint32_t pid;
    uintptr_t address;
    uintptr_t dtb;
    void* buffer;
    size_t size;
} read_invoke, * pread_invoke;

typedef struct _write_invoke {
    uint32_t pid;
    uintptr_t directory_table;
    uintptr_t address;
    void* buffer;
    size_t size;
} write_invoke, * pwrite_invoke;

typedef struct _base_invoke {
    uint32_t pid;
    uintptr_t handle;
    const char* name;
    size_t size;
} base_invoke, * pbase_invoke;

typedef struct _read_kernel_invoke {
    uintptr_t address;
    void* buffer;
    size_t size;
    uint32_t memory_type;
} read_kernel_invoke, * pread_kernel_invoke;

typedef struct _translate_invoke {
    uintptr_t virtual_address;
    uintptr_t directory_base;
    void* physical_address;
} translate_invoke, * ptranslate_invoke;

typedef struct _dtb_invoke {
    uint32_t pid;
    uintptr_t dtb;
} dtb_invoke, * pdtb_invoke;

typedef struct _hide_process_invoke {
    uint32_t process_id;
} hide_process_invoke, * phide_process_invoke;

typedef struct _mouse_invoke {
    long           x;
    long           y;
    unsigned short button_flags;
    ULONG          ExtraInformation;
} mouse_invoke, * pmouse_invoke;

typedef struct _MouseInputPacket {
    long           x;
    long           y;
    unsigned short button_flags;
    ULONG          ExtraInformation;
} MouseInputPacket;

typedef struct _handle_information {
    wchar_t       name[100];
    unsigned long stamp;
} handle_information, * phandle_information;

typedef struct _invoke_data
{
    uint32_t unique;
    requests code;
    void* data;
} invoke_data, * pinvoke_data;
