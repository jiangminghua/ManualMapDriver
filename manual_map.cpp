#include <ntifs.h>
#include <ntimage.h>
#include <ntstrsafe.h>

// Require exception directory registration for mapped images.
#define MANUAL_MAP_REQUIRE_EXCEPTION_TABLE 1

// Tags are ASCII to keep pool debugging clear.
#define TAG_FILE 'fPeF'
#define TAG_IMG  'gPeF'
#define TAG_MOD  'mPeF'

extern "C" NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);
static VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject);

// Self-test mapping during DriverEntry. Set to 0 for normal builds.

#define MANUAL_MAP_SELFTEST_STRICT 0
//#define MANUAL_MAP_SELFTEST_PATH L"\\??\\C:\\Users\\ugvje\\Desktop\\WinIPTCollectorRelease.V1.0\\VT_Driver.sys"
#define MANUAL_MAP_SELFTEST_PATH L"\\??\\C:\\test.sys"
// Log file (kernel path).
#define MANUAL_MAP_LOG_PATH L"\\??\\C:\\ManualMap2.log"
ULONG64* AddressOfEntryPoint=NULL;
typedef struct _MANUAL_MAP_IMAGE {
    PVOID ImageBase;
    ULONG ImageSize;
    PIMAGE_RUNTIME_FUNCTION_ENTRY FunctionTable;
    ULONG FunctionTableCount;
    BOOLEAN FunctionTableRegistered;
} MANUAL_MAP_IMAGE, *PMANUAL_MAP_IMAGE;

typedef enum _SYSTEM_INFORMATION_CLASS {
    SystemModuleInformation = 11
} SYSTEM_INFORMATION_CLASS;

typedef struct _SYSTEM_MODULE_ENTRY {
    PVOID  Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
} SYSTEM_MODULE_ENTRY, *PSYSTEM_MODULE_ENTRY;

typedef struct _SYSTEM_MODULE_INFORMATION {
    ULONG NumberOfModules;
    SYSTEM_MODULE_ENTRY Modules[1];
} SYSTEM_MODULE_INFORMATION, *PSYSTEM_MODULE_INFORMATION;

extern "C" NTSTATUS ZwQuerySystemInformation(
    _In_ SYSTEM_INFORMATION_CLASS SystemInformationClass,
    _Out_writes_bytes_opt_(SystemInformationLength) PVOID SystemInformation,
    _In_ ULONG SystemInformationLength,
    _Out_opt_ PULONG ReturnLength
);

typedef BOOLEAN(*PFN_RTL_ADD_FUNCTION_TABLE)(
    _In_reads_(EntryCount) PIMAGE_RUNTIME_FUNCTION_ENTRY FunctionTable,
    _In_ ULONG EntryCount,
    _In_ ULONGLONG BaseAddress
);

typedef BOOLEAN(*PFN_RTL_DELETE_FUNCTION_TABLE)(
    _In_ PIMAGE_RUNTIME_FUNCTION_ENTRY FunctionTable
);

typedef ULONG64(*PFN_RTL_INSERT_INVERTED_FUNCTION_TABLE)(
    PVOID ImageBase,
    ULONG SizeOfImage
);

// Global function pointer for RtlInsertInvertedFunctionTable
PFN_RTL_INSERT_INVERTED_FUNCTION_TABLE g_RtlInsertInvertedFunctionTable = NULL;

static NTSTATUS ReadFileToBuffer(
    _In_ PCUNICODE_STRING FilePath,
    _Out_ PVOID* Buffer,
    _Out_ ULONG* Size
);

static NTSTATUS ManualMapImage(
    _In_ PVOID FileBuffer,
    _In_ ULONG FileSize,
    _Out_ PMANUAL_MAP_IMAGE Image,
    _In_ BOOLEAN RegisterExceptionTable
);

static NTSTATUS LogInit();
static VOID LogClose();
static NTSTATUS LogWriteInternal(
    _In_z_ const char* File,
    _In_ ULONG Line,
    _In_z_ const char* Function,
    _In_z_ _Printf_format_string_ const char* Format,
    ...
);
#define log(...) LogWriteInternal(__FILE__, __LINE__, __FUNCTION__, __VA_ARGS__)

extern "C" VOID AsmSubRsp100();
extern "C" VOID AsmAddRsp100();

NTSTATUS ManualMapImageFromFileEx(
    _In_ PCUNICODE_STRING FilePath,
    _Out_ PMANUAL_MAP_IMAGE Image
);

VOID ManualUnmapImage(
    _Inout_ PMANUAL_MAP_IMAGE Image
);

static NTSTATUS CopySections(
    _In_ PVOID FileBuffer,
    _In_ ULONG FileSize,
    _In_ PVOID ImageBase,
    _In_ ULONG ImageSize
);

static NTSTATUS ApplyRelocations(
    _In_ PVOID ImageBase,
    _In_ ULONGLONG NewBase,
    _In_ ULONGLONG OldBase
);

static NTSTATUS ResolveImports(
    _In_ PVOID ImageBase
);

static NTSTATUS RegisterExceptionDirectory(
    _Inout_ PMANUAL_MAP_IMAGE Image
);

static PFN_RTL_ADD_FUNCTION_TABLE ResolveRtlAddFunctionTable();
static PFN_RTL_DELETE_FUNCTION_TABLE ResolveRtlDeleteFunctionTable();

static PIMAGE_NT_HEADERS64 ImageNtHeader64(
    _In_ PVOID ImageBase
);

static BOOLEAN AnsiEqualsInsensitive(
    _In_z_ const char* A,
    _In_z_ const char* B
);

static PVOID FindKernelModuleBase(
    _In_z_ const char* ModuleName
);

static PVOID FindExportByName(
    _In_ PVOID ModuleBase,
    _In_z_ const char* ExportName
);

static PVOID FindExportByOrdinal(
    _In_ PVOID ModuleBase,
    _In_ USHORT Ordinal
);

static NTSTATUS ManualMapSelfTest();
static VOID ManualMapSelfTestWorker(_In_ PVOID StartContext);

typedef NTSTATUS(*ThreadEntryFunc)(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);
ThreadEntryFunc sysEntryPoint;

NTSTATUS systemthread() {
    
    NTSTATUS testStatus = ManualMapSelfTest();
    if (!NT_SUCCESS(testStatus)) {
        log("ManualMapSelfTest failed: 0x%08X", testStatus);
        log("DriverEntry failing due to selftest strict mode");
        PsTerminateSystemThread(testStatus);
        return testStatus;
    }


    sysEntryPoint = (ThreadEntryFunc)(AddressOfEntryPoint);
    log("EntryPoint at: %p", sysEntryPoint);
    if (AddressOfEntryPoint != NULL)
    {
        AsmSubRsp100();
        __try
        {

            sysEntryPoint(NULL, NULL);
        }
        __except (1)
        {
            log("Exception in DriverEntry of manually mapped driver");
        }


        AsmAddRsp100();
    }

	PsTerminateSystemThread(STATUS_SUCCESS);
    return STATUS_SUCCESS;
}
extern "C" NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    //UNREFERENCED_PARAMETER(RegistryPath);
    LogInit();
	log("DriverEntry called");
	
    // Get NT kernel base address
    PVOID ntImageBase = FindKernelModuleBase("ntoskrnl.exe");
    if (!ntImageBase) {
        log("Failed to find ntoskrnl.exe base address");
        return STATUS_UNSUCCESSFUL;
    }
    
    // Initialize RtlInsertInvertedFunctionTable function pointer
    g_RtlInsertInvertedFunctionTable = (PFN_RTL_INSERT_INVERTED_FUNCTION_TABLE)((PUCHAR)ntImageBase + 0x42ED2c);
    log("ntoskrnl.exe base: %p", ntImageBase);
    log("RtlInsertInvertedFunctionTable: %p", g_RtlInsertInvertedFunctionTable);
	
    // Create a system thread to call systemthread()
    HANDLE threadHandle = NULL;
    NTSTATUS status = PsCreateSystemThread(
        &threadHandle,          // Thread handle
        THREAD_ALL_ACCESS,      // Desired access
        NULL,                   // Object attributes
        NULL,                   // Process handle
        NULL,                   // Client ID
        (PKSTART_ROUTINE)systemthread,  // Start routine
        NULL                    // Start context
    );
    
    if (NT_SUCCESS(status))
    {
        // Close the thread handle since we don't need it anymore
        ZwClose(threadHandle);
    }
    else
    {
        log("Failed to create system thread: 0x%08X", status);
    }
        
    //DriverObject->DriverUnload = DriverUnload;
    

    return STATUS_SUCCESS;
}

static VOID DriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    LogClose();
}



#define HOOK_STOLEN_BYTES   15

/* mov rax, imm64 (10) + jmp rax (2) = 12 bytes */
#define HOOK_JMP_SIZE       12

typedef struct _HOOK_CONTEXT {
    PVOID   TargetFunction;
    PVOID   DetourFunction;
    PVOID   Trampoline;
    UCHAR   OriginalBytes[HOOK_STOLEN_BYTES];
    BOOLEAN Installed;
} HOOK_CONTEXT, * PHOOK_CONTEXT;

typedef struct _MAPPED_MODULE_INFO {
    ULONG_PTR Base;
    ULONG Size;
} MAPPED_MODULE_INFO, * PMAPPED_MODULE_INFO;


MAPPED_MODULE_INFO g_MappedModule = { 0 };
HOOK_CONTEXT       g_HookCtx = { 0 };


static void WriteAbsJmp(PUCHAR dest, PVOID target)
{
    dest[0] = 0x48;                        /* REX.W            */
    dest[1] = 0xB8;                        /* MOV RAX, imm64   */
    *(PVOID*)(dest + 2) = target;           /* 8-byte address   */
    dest[10] = 0xFF;                        /* JMP RAX          */
    dest[11] = 0xE0;
}


typedef struct _INVERTED_FUNCTION_TABLE_ENTRY {
    PVOID FunctionTable;  // +0x00
    PVOID             ImageBase;      // +0x08
    ULONG             SizeOfImage;    // +0x10
    ULONG             SizeOfTable;    // +0x14
} INVERTED_FUNCTION_TABLE_ENTRY, * PINVERTED_FUNCTION_TABLE_ENTRY;

/* ------------------------------------------------------------------ */
/*  Original function type                                             */
/* ------------------------------------------------------------------ */

typedef PVOID(NTAPI* PFN_RTLPX_LOOKUP)(PVOID  ControlPc, PINVERTED_FUNCTION_TABLE_ENTRY Result);

extern "C" PIMAGE_NT_HEADERS
NTAPI
RtlImageNtHeader(
    PVOID Base
);

/* Local RUNTIME_FUNCTION mirror (avoid conflict with main.c) */
typedef struct _RTF {
    ULONG BeginAddress;
    ULONG EndAddress;
    ULONG UnwindInfoAddress;
} RTF;
/* ------------------------------------------------------------------ */
/*  Detour ！ same calling convention as RtlpxLookupFunctionTable       */
/* ------------------------------------------------------------------ */

static PVOID NTAPI DetourRtlpxLookupFunctionTable(PVOID  ControlPc, PINVERTED_FUNCTION_TABLE_ENTRY Result)
{
    ULONG_PTR pc = (ULONG_PTR)ControlPc;

    if (g_MappedModule.Base != 0 &&
        pc >= g_MappedModule.Base &&
        pc < g_MappedModule.Base + g_MappedModule.Size)
    {
        DbgBreakPoint();
        PIMAGE_NT_HEADERS nt = RtlImageNtHeader((PVOID)g_MappedModule.Base);
        if (nt) {
            IMAGE_DATA_DIRECTORY dir =
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];

            if (dir.VirtualAddress != 0 && dir.Size != 0) {
                Result->ImageBase = (PVOID)g_MappedModule.Base;
                Result->SizeOfImage = g_MappedModule.Size;
                Result->FunctionTable = (PVOID)(g_MappedModule.Base + dir.VirtualAddress);
                Result->SizeOfTable = dir.Size / sizeof(RTF);
                return (PVOID)(g_MappedModule.Base + dir.VirtualAddress);
            }
        }
    }

    /* Not our module ！ forward to original via trampoline */
    return ((PFN_RTLPX_LOOKUP)g_HookCtx.Trampoline)(ControlPc, Result);
}

PVOID FindPattern(PVOID base, SIZE_T size, const UCHAR* pattern, const CHAR* mask)
{
    const UCHAR* start = (const UCHAR*)base;
    SIZE_T maskLen = 0;
    SIZE_T i, j;

    while (mask[maskLen]) maskLen++;
    if (maskLen == 0 || size < maskLen) return NULL;

    for (i = 0; i <= size - maskLen; i++) {
        BOOLEAN found = TRUE;
        for (j = 0; j < maskLen; j++) {
            if (mask[j] == 'x' && start[i + j] != pattern[j]) {
                found = FALSE;
                break;
            }
        }
        if (found) return (PVOID)(start + i);
    }
    return NULL;
}


PVOID FindRtlpxLookupFunctionTable(PVOID ntBase, ULONG ntSize)
{
    UNICODE_STRING routineName;
    PVOID pExported;
    PUCHAR code;
    ULONG i;

    /* ---- Method 1: scan from exported RtlLookupFunctionEntry ---- */
    RtlInitUnicodeString(&routineName, L"RtlLookupFunctionEntry");
    pExported = MmGetSystemRoutineAddress(&routineName);
    if (pExported) {
        DbgPrint("[Pattern] RtlLookupFunctionEntry at %p\n", pExported);

        code = (PUCHAR)pExported;
        for (i = 0; i < 128; i++) {
            if (code[i] == 0xE8) {                         /* CALL rel32 */
                LONG rel = *(LONG*)(code + i + 1);
                PVOID target = (PVOID)(code + i + 5 + rel);

                /* Validate target is within ntoskrnl image */
                if ((ULONG_PTR)target >= (ULONG_PTR)ntBase &&
                    (ULONG_PTR)target < (ULONG_PTR)ntBase + ntSize)
                {
                    DbgPrint("[Pattern] RtlpxLookupFunctionTable candidate at %p "
                        "(call at RtlLookupFunctionEntry+0x%x)\n", target, i);
                    return target;
                }
            }
        }
        DbgPrint("[Pattern] No valid CALL found in RtlLookupFunctionEntry\n");
    }

    /*
     * ---- Method 2 (fallback): direct pattern scan in ntoskrnl ----
     * Update the pattern/mask below for your specific Windows build.
     * Use IDA to find the prologue bytes of RtlpxLookupFunctionTable.
     *
     * Example (Windows 10 21H2 / Windows 11 22H2):
     *   48 89 5C 24 08  mov [rsp+8], rbx
     *   48 89 6C 24 10  mov [rsp+10h], rbp
     *   48 89 74 24 18  mov [rsp+18h], rsi
     *   57              push rdi
     *   41 56           push r14
     *   41 57           push r15
     *   48 83 EC 20     sub rsp, 20h
     */
    {
        static const UCHAR sig[] = {
            0x48, 0x89, 0x5C, 0x24, 0x08,
            0x48, 0x89, 0x6C, 0x24, 0x10,
            0x48, 0x89, 0x74, 0x24, 0x18,
            0x57,
            0x41, 0x56,
            0x41, 0x57,
            0x48, 0x83, 0xEC, 0x20
        };
        static const CHAR mask[] =
            "xxxxx" "xxxxx" "xxxxx" "x" "xx" "xx" "xxxx";

        PVOID result = FindPattern(ntBase, ntSize, sig, mask);
        if (result) {
            DbgPrint("[Pattern] RtlpxLookupFunctionTable via signature at %p\n", result);
            return result;
        }
    }

    DbgPrint("[Pattern] RtlpxLookupFunctionTable NOT found\n");
    return NULL;
}

NTSTATUS InstallRtlpxHook(PVOID ntBase, ULONG ntSize)
{
    PUCHAR target;
    PUCHAR trampoline;
    UCHAR  hookPatch[HOOK_STOLEN_BYTES];
    KIRQL  irql;
    int    i;

    if (g_HookCtx.Installed)
        return STATUS_ALREADY_REGISTERED;
    DbgBreakPoint();
    /* 1. Locate target function */
    target = (PUCHAR)FindRtlpxLookupFunctionTable(ntBase, ntSize);
    target = (PUCHAR)(0x27DCB0 + (ULONG64)ntBase);//14027DCB0
    if (!target) {
        DbgPrint("[Hook] FAILED ！ RtlpxLookupFunctionTable not found\n");
        return STATUS_NOT_FOUND;
    }

    /* Get physical address of target and remap it */
    PHYSICAL_ADDRESS physAddr = MmGetPhysicalAddress(target);
    DbgPrint("[Hook] Target VA: %p -> PA: %p\n", target, (PVOID)physAddr.QuadPart);

    /* Remap physical address to virtual address */
    PVOID remappedVa = MmMapIoSpace(physAddr, HOOK_STOLEN_BYTES + 16, MmNonCached);
    if (!remappedVa) {
        DbgPrint("[Hook] FAILED ！ MmMapIoSpace\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    DbgPrint("[Hook] Remapped VA: %p\n", remappedVa);

    /* 2. Allocate executable trampoline (stolen bytes + jmp back) */
    trampoline = (PUCHAR)ExAllocatePoolWithTag(
        NonPagedPoolExecute,
        HOOK_STOLEN_BYTES + HOOK_JMP_SIZE,
        'kooH');
    if (!trampoline) {
        DbgPrint("[Hook] FAILED ！ trampoline allocation\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* 3. Save original bytes */
    RtlCopyMemory(g_HookCtx.OriginalBytes, target, HOOK_STOLEN_BYTES);

    /* 4. Build trampoline: original prologue + jmp back to target+N */
    RtlCopyMemory(trampoline, target, HOOK_STOLEN_BYTES);
    WriteAbsJmp(trampoline + HOOK_STOLEN_BYTES, target + HOOK_STOLEN_BYTES);

    /* 5. Fill context */
    g_HookCtx.TargetFunction = target;
    g_HookCtx.DetourFunction = (PVOID)DetourRtlpxLookupFunctionTable;
    g_HookCtx.Trampoline = trampoline;

    /* 6. Build hook patch: jmp detour + NOP padding */
    WriteAbsJmp(hookPatch, (PVOID)DetourRtlpxLookupFunctionTable);
    for (i = HOOK_JMP_SIZE; i < HOOK_STOLEN_BYTES; i++)
        hookPatch[i] = 0x90;

    /* 7. Patch target function */
    //irql = WpOff();
    RtlCopyMemory(remappedVa, hookPatch, HOOK_STOLEN_BYTES);
    //WpOn(irql);

    g_HookCtx.Installed = TRUE;

    DbgPrint("[Hook] Installed: target=%p  detour=%p  trampoline=%p\n",
        target, g_HookCtx.DetourFunction, trampoline);
    return STATUS_SUCCESS;
}

NTSTATUS GetNtModuleInfo(PVOID* BaseAddress, PULONG Size)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG bufferSize = 0;
    PSYSTEM_MODULE_INFORMATION moduleInfo = NULL;

    status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH) {
        KdPrint(("ZwQuerySystemInformation failed: 0x%08X\n", status));
        return status;
    }

    moduleInfo = (PSYSTEM_MODULE_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, bufferSize, 'ModN');
    if (moduleInfo == NULL) {
        KdPrint(("ExAllocatePoolWithTag failed\n"));
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = ZwQuerySystemInformation(SystemModuleInformation, moduleInfo, bufferSize, &bufferSize);
    if (!NT_SUCCESS(status)) {
        KdPrint(("ZwQuerySystemInformation failed: 0x%08X\n", status));
        ExFreePoolWithTag(moduleInfo, 'ModN');
        return status;
    }

    if (moduleInfo->NumberOfModules > 0) {
        *BaseAddress = moduleInfo->Modules[0].ImageBase;
        *Size = moduleInfo->Modules[0].ImageSize;

    }

    ExFreePoolWithTag(moduleInfo, 'ModN');
    return status;
}

static NTSTATUS ManualMapSelfTest()
{
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, MANUAL_MAP_SELFTEST_PATH);
    MANUAL_MAP_IMAGE image = {};
    NTSTATUS status = ManualMapImageFromFileEx(&path, &image);
    log("ManualMapSelfTest: status=0x%08X base=%p size=0x%lx\n",status, image.ImageBase, image.ImageSize);
    if (NT_SUCCESS(status)) {
        /* Install the inline hook on RtlpxLookupFunctionTable */
        g_MappedModule.Base = (ULONG_PTR)image.ImageBase;
		g_MappedModule.Size = image.ImageSize;
        PVOID ntBase = NULL;
        ULONG ntSize = 0;
        status = GetNtModuleInfo(&ntBase, &ntSize);
        status = InstallRtlpxHook(ntBase, ntSize);
        if (!NT_SUCCESS(status)) {
            DbgPrint("Hook installation failed: 0x%08X\n", status);
        }
		//auto rett = g_RtlInsertInvertedFunctionTable(image.ImageBase, image.ImageSize);
		//DbgPrint("RtlInsertInvertedFunctionTable returned: %lu\n", rett);
        //ManualUnmapImage(&image);
    }
    return status;
}

static VOID ManualMapSelfTestWorker(_In_ PVOID StartContext)
{
    UNREFERENCED_PARAMETER(StartContext);
    NTSTATUS status = ManualMapSelfTest();
    if (!NT_SUCCESS(status)) {
        log("ManualMapSelfTest failed: 0x%08X", status);
    }
    PsTerminateSystemThread(status);
}

// Simple file logger for DriverEntry failures (PASSIVE_LEVEL only).
static HANDLE g_LogHandle = NULL;
static BOOLEAN g_LogInitialized = FALSE;

static NTSTATUS LogInit()
{
    if (g_LogInitialized) {
        return STATUS_SUCCESS;
    }

    g_LogInitialized = TRUE;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb = {};

    RtlInitUnicodeString(&path, MANUAL_MAP_LOG_PATH);
    InitializeObjectAttributes(&oa, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    return ZwCreateFile(&g_LogHandle,
        FILE_APPEND_DATA | SYNCHRONIZE,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL, 0);
}

static VOID LogClose()
{
    if (g_LogHandle) {
        ZwClose(g_LogHandle);
        g_LogHandle = NULL;
    }
}

static const char* LogBaseName(_In_z_ const char* Path)
{
    if (!Path) {
        return "unknown";
    }

    const char* base = Path;
    for (const char* p = Path; *p; ++p) {
        if (*p == '\\' || *p == '/') {
            base = p + 1;
        }
    }
    return base;
}

static NTSTATUS LogWriteInternal(
    _In_z_ const char* File,
    _In_ ULONG Line,
    _In_z_ const char* Function,
    _In_z_ _Printf_format_string_ const char* Format,
    ...
)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (!g_LogHandle) {
        NTSTATUS openStatus = LogInit();
        if (!NT_SUCCESS(openStatus)) {
            return openStatus;
        }
    }

    CHAR buffer[512] = {};
    size_t prefixLen = 0;
    NTSTATUS status;
    LARGE_INTEGER systemTime = {};
    LARGE_INTEGER localTime = {};
    TIME_FIELDS tf = {};
    const char* baseName = LogBaseName(File);

    KeQuerySystemTimePrecise(&systemTime);
    ExSystemTimeToLocalTime(&systemTime, &localTime);
    RtlTimeToTimeFields(&localTime, &tf);

    status = RtlStringCbPrintfA(buffer, sizeof(buffer),
        "[%04hu-%02hu-%02hu %02hu:%02hu:%02hu.%03hu] %s:%lu %s: ",
        tf.Year, tf.Month, tf.Day,
        tf.Hour, tf.Minute, tf.Second, tf.Milliseconds,
        baseName, Line, Function ? Function : "unknown");
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlStringCbLengthA(buffer, sizeof(buffer), &prefixLen);
    if (prefixLen >= sizeof(buffer)) {
        return STATUS_BUFFER_OVERFLOW;
    }

    va_list args;
    va_start(args, Format);
    status = RtlStringCbVPrintfA(buffer + prefixLen, sizeof(buffer) - prefixLen, Format, args);
    va_end(args);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // Add CRLF for readability.
    size_t len = 0;
    RtlStringCbLengthA(buffer, sizeof(buffer), &len);
    if (len + 2 < sizeof(buffer)) {
        buffer[len++] = '\r';
        buffer[len++] = '\n';
        buffer[len] = '\0';
    }

    IO_STATUS_BLOCK iosb = {};
    status = ZwWriteFile(g_LogHandle, NULL, NULL, NULL, &iosb, buffer, (ULONG)len, NULL, NULL);
    return status;
}

// Public helper: read a PE from disk, map it into nonpaged memory, and fix reloc/imports.
NTSTATUS ManualMapImageFromFile(
    _In_ PCUNICODE_STRING FilePath,
    _Out_ PVOID* ImageBase,
    _Out_ ULONG* ImageSize
)
{
    NTSTATUS status;
    PVOID fileBuffer = NULL;
    ULONG fileSize = 0;
    MANUAL_MAP_IMAGE image = {};

    if (!ImageBase || !ImageSize) {
        return STATUS_INVALID_PARAMETER;
    }
    *ImageBase = NULL;
    *ImageSize = 0;

#if MANUAL_MAP_REQUIRE_EXCEPTION_TABLE
    // Enforce exception table support by requiring the Ex API (so it can be unregistered).
    UNREFERENCED_PARAMETER(FilePath);
    return STATUS_NOT_SUPPORTED;
#endif

    status = ReadFileToBuffer(FilePath, &fileBuffer, &fileSize);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ManualMapImage(fileBuffer, fileSize, &image, FALSE);
    if (NT_SUCCESS(status)) {
        *ImageBase = image.ImageBase;
        *ImageSize = image.ImageSize;
    }

    if (fileBuffer) {
        ExFreePoolWithTag(fileBuffer, TAG_FILE);
    }
    return status;
}

// Preferred helper: returns full context so caller can unregister exception tables.
NTSTATUS ManualMapImageFromFileEx(
    _In_ PCUNICODE_STRING FilePath,
    _Out_ PMANUAL_MAP_IMAGE Image
)
{
    NTSTATUS status;
    PVOID fileBuffer = NULL;
    ULONG fileSize = 0;

    if (!Image) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Image, sizeof(*Image));

    status = ReadFileToBuffer(FilePath, &fileBuffer, &fileSize);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ManualMapImage(fileBuffer, fileSize, Image, TRUE);

    if (fileBuffer) {
        ExFreePoolWithTag(fileBuffer, TAG_FILE);
    }
    return status;
}

VOID ManualUnmapImage(
    _Inout_ PMANUAL_MAP_IMAGE Image
)
{
    if (!Image) {
        return;
    }

    if (Image->FunctionTableRegistered && Image->FunctionTable) {
        PFN_RTL_DELETE_FUNCTION_TABLE fn = ResolveRtlDeleteFunctionTable();
        if (fn) {
            fn(Image->FunctionTable);
        }
    }

    if (Image->ImageBase) {
        ExFreePoolWithTag(Image->ImageBase, TAG_IMG);
    }

    RtlZeroMemory(Image, sizeof(*Image));
}

static NTSTATUS ReadFileToBuffer(
    _In_ PCUNICODE_STRING FilePath,
    _Out_ PVOID* Buffer,
    _Out_ ULONG* Size
)
{
    NTSTATUS status;
    HANDLE fileHandle = NULL;
    IO_STATUS_BLOCK iosb = { 0 };
    FILE_STANDARD_INFORMATION fsi = { 0 };
    OBJECT_ATTRIBUTES oa;

    if (!FilePath || !Buffer || !Size) {
        return STATUS_INVALID_PARAMETER;
    }
    *Buffer = NULL;
    *Size = 0;

    InitializeObjectAttributes(&oa, (PUNICODE_STRING)FilePath,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);

    status = ZwCreateFile(&fileHandle,
        GENERIC_READ,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL, 0);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = ZwQueryInformationFile(fileHandle, &iosb, &fsi,
        sizeof(fsi), FileStandardInformation);
    if (!NT_SUCCESS(status)) {
        ZwClose(fileHandle);
        return status;
    }

    if (fsi.EndOfFile.QuadPart <= 0 || fsi.EndOfFile.QuadPart > MAXULONG) {
        ZwClose(fileHandle);
        return STATUS_INVALID_BUFFER_SIZE;
    }

    *Size = (ULONG)fsi.EndOfFile.QuadPart;

#if (NTDDI_VERSION >= NTDDI_WIN10_RS5)
    *Buffer = ExAllocatePool2(POOL_FLAG_NON_PAGED, *Size, TAG_FILE);
#else
    *Buffer = ExAllocatePoolWithTag(NonPagedPoolNx, *Size, TAG_FILE);
#endif
    if (!*Buffer) {
        ZwClose(fileHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = ZwReadFile(fileHandle, NULL, NULL, NULL, &iosb,
        *Buffer, *Size, NULL, NULL);

    ZwClose(fileHandle);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(*Buffer, TAG_FILE);
        *Buffer = NULL;
        *Size = 0;
    }
    return status;
}

static NTSTATUS ManualMapImage(
    _In_ PVOID FileBuffer,
    _In_ ULONG FileSize,
    _Out_ PMANUAL_MAP_IMAGE Image,
    _In_ BOOLEAN RegisterExceptionTable
)
{
    if (!FileBuffer || !Image) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Image, sizeof(*Image));

    if (FileSize < sizeof(IMAGE_DOS_HEADER)) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)FileBuffer;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    if ((ULONG)dos->e_lfanew > FileSize - sizeof(IMAGE_NT_HEADERS64)) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)FileBuffer + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    ULONG sizeOfImage = nt->OptionalHeader.SizeOfImage;
    ULONG sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
    if (sizeOfImage == 0 || sizeOfHeaders == 0) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

//#if (NTDDI_VERSION >= NTDDI_WIN10_RS5)
//    PVOID imageBase = ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, sizeOfImage, TAG_IMG);
//#else
//    PVOID imageBase = ExAllocatePoolWithTag(NonPagedPoolNx, sizeOfImage, TAG_IMG);
//#endif
    PVOID imageBase = ExAllocatePoolWithTag(NonPagedPoolExecute, sizeOfImage, TAG_IMG);
    if (!imageBase) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    DbgBreakPoint();
    RtlZeroMemory(imageBase, sizeOfImage);
    ULONG copySize = (sizeOfHeaders > FileSize) ? FileSize : sizeOfHeaders;
    RtlCopyMemory(imageBase, FileBuffer, copySize);

    NTSTATUS status = CopySections(FileBuffer, FileSize, imageBase, sizeOfImage);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(imageBase, TAG_IMG);
        return status;
    }

    status = ApplyRelocations(imageBase, (ULONGLONG)imageBase, nt->OptionalHeader.ImageBase);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(imageBase, TAG_IMG);
        return status;
    }

    status = ResolveImports(imageBase);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(imageBase, TAG_IMG);
        return status;
    }

    Image->ImageBase = imageBase;
    Image->ImageSize = sizeOfImage;

    if (RegisterExceptionTable || MANUAL_MAP_REQUIRE_EXCEPTION_TABLE) {
        status = RegisterExceptionDirectory(Image);
        if (!NT_SUCCESS(status)) {
            ExFreePoolWithTag(imageBase, TAG_IMG);
            RtlZeroMemory(Image, sizeof(*Image));
            return status;
        }
    }

    return STATUS_SUCCESS;
}

static NTSTATUS CopySections(
    _In_ PVOID FileBuffer,
    _In_ ULONG FileSize,
    _In_ PVOID ImageBase,
    _In_ ULONG ImageSize
)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)FileBuffer;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)FileBuffer + dos->e_lfanew);
    USHORT numSections = nt->FileHeader.NumberOfSections;
    PIMAGE_SECTION_HEADER sec = IMAGE_FIRST_SECTION(nt);

    for (USHORT i = 0; i < numSections; ++i, ++sec) {
        ULONG rawSize = sec->SizeOfRawData;
        ULONG rawPtr = sec->PointerToRawData;
        ULONG virtSize = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : rawSize;
        ULONG virtAddr = sec->VirtualAddress;

        if (virtAddr >= ImageSize) {
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        if (rawSize == 0) {
            continue;
        }
        if (rawPtr > FileSize || rawPtr + rawSize > FileSize) {
            return STATUS_INVALID_IMAGE_FORMAT;
        }

        ULONG copySize = rawSize;
        if (virtAddr + copySize > ImageSize) {
            return STATUS_INVALID_IMAGE_FORMAT;
        }
        if (virtSize < copySize) {
            copySize = virtSize;
        }

        RtlCopyMemory((PUCHAR)ImageBase + virtAddr, (PUCHAR)FileBuffer + rawPtr, copySize);
    }

    return STATUS_SUCCESS;
}

static NTSTATUS ApplyRelocations(
    _In_ PVOID ImageBase,
    _In_ ULONGLONG NewBase,
    _In_ ULONGLONG OldBase
)
{
    if (NewBase == OldBase) {
        return STATUS_SUCCESS;
    }

    PIMAGE_NT_HEADERS64 nt = ImageNtHeader64(ImageBase);
    if (!nt) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    AddressOfEntryPoint = (ULONG64*)((PUCHAR)ImageBase + nt->OptionalHeader.AddressOfEntryPoint);
	log("ImageBase=%llx,EntryPoint at: %p", ImageBase, AddressOfEntryPoint);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return STATUS_CONFLICTING_ADDRESSES;
    }

    ULONGLONG delta = NewBase - OldBase;
    PUCHAR relocBase = (PUCHAR)ImageBase + dir.VirtualAddress;
    PUCHAR relocEnd = relocBase + dir.Size;

    while (relocBase < relocEnd) {
        PIMAGE_BASE_RELOCATION reloc = (PIMAGE_BASE_RELOCATION)relocBase;
        if (reloc->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) {
            break;
        }

        ULONG entryCount = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(USHORT);
        PUSHORT entries = (PUSHORT)(reloc + 1);

        for (ULONG i = 0; i < entryCount; ++i) {
            USHORT type = entries[i] >> 12;
            USHORT offset = entries[i] & 0x0FFF;
            PUCHAR patchAddr = (PUCHAR)ImageBase + reloc->VirtualAddress + offset;

            switch (type) {
            case IMAGE_REL_BASED_ABSOLUTE:
                break;
            case IMAGE_REL_BASED_DIR64:
                *(ULONGLONG*)patchAddr += delta;
                break;
            default:
                return STATUS_INVALID_IMAGE_FORMAT;
            }
        }

        relocBase += reloc->SizeOfBlock;
    }

    return STATUS_SUCCESS;
}

static NTSTATUS ResolveImports(
    _In_ PVOID ImageBase
)
{
    PIMAGE_NT_HEADERS64 nt = ImageNtHeader64(ImageBase);
    if (!nt) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return STATUS_SUCCESS;
    }

    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((PUCHAR)ImageBase + dir.VirtualAddress);
    for (; imp->Name; ++imp) {
        const char* moduleName = (const char*)((PUCHAR)ImageBase + imp->Name);
        PVOID moduleBase = FindKernelModuleBase(moduleName);

        ULONGLONG thunkRva = imp->FirstThunk;
        ULONGLONG origThunkRva = imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk;

        PIMAGE_THUNK_DATA64 thunk = (PIMAGE_THUNK_DATA64)((PUCHAR)ImageBase + thunkRva);
        PIMAGE_THUNK_DATA64 origThunk = (PIMAGE_THUNK_DATA64)((PUCHAR)ImageBase + origThunkRva);

        for (; origThunk->u1.AddressOfData; ++origThunk, ++thunk) {
            PVOID func = NULL;
            if (origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                USHORT ordinal = (USHORT)(origThunk->u1.Ordinal & 0xFFFF);
                if (moduleBase) {
                    func = FindExportByOrdinal(moduleBase, ordinal);
                }
            } else {
                PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)((PUCHAR)ImageBase + origThunk->u1.AddressOfData);
                const char* funcName = (const char*)ibn->Name;

                if (moduleBase) {
                    func = FindExportByName(moduleBase, funcName);
                }
                if (!func) {
                    UNICODE_STRING uName;
                    ANSI_STRING aName;
                    RtlInitAnsiString(&aName, funcName);
                    if (NT_SUCCESS(RtlAnsiStringToUnicodeString(&uName, &aName, TRUE))) {
                        func = MmGetSystemRoutineAddress(&uName);
                        RtlFreeUnicodeString(&uName);
                    }
                }
            }

            if (!func) {
                return STATUS_PROCEDURE_NOT_FOUND;
            }
            thunk->u1.Function = (ULONGLONG)func;
        }
    }

    return STATUS_SUCCESS;
}

static NTSTATUS RegisterExceptionDirectory(
    _Inout_ PMANUAL_MAP_IMAGE Image
)
{
    if (!Image || !Image->ImageBase || Image->ImageSize == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    PIMAGE_NT_HEADERS64 nt = ImageNtHeader64(Image->ImageBase);
    if (!nt) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
#if MANUAL_MAP_REQUIRE_EXCEPTION_TABLE
        return STATUS_NOT_SUPPORTED;
#else
        return STATUS_SUCCESS;
#endif
    }

    if (dir.VirtualAddress >= Image->ImageSize ||
        dir.VirtualAddress + dir.Size > Image->ImageSize) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    if (dir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) || (dir.Size % sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) != 0) {
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    PIMAGE_RUNTIME_FUNCTION_ENTRY table = (PIMAGE_RUNTIME_FUNCTION_ENTRY)((PUCHAR)Image->ImageBase + dir.VirtualAddress);
    ULONG count = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);

    /*PFN_RTL_ADD_FUNCTION_TABLE fn = ResolveRtlAddFunctionTable();
    if (!fn) {
        return STATUS_NOT_SUPPORTED;
    }

    if (!fn(table, count, (ULONGLONG)Image->ImageBase)) {
        return STATUS_UNSUCCESSFUL;
    }*/

    Image->FunctionTable = table;
    Image->FunctionTableCount = count;
    Image->FunctionTableRegistered = TRUE;
    return STATUS_SUCCESS;
}

static PFN_RTL_ADD_FUNCTION_TABLE ResolveRtlAddFunctionTable()
{
    static PFN_RTL_ADD_FUNCTION_TABLE fn = NULL;
    static BOOLEAN resolved = FALSE;
    if (!resolved) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"RtlAddFunctionTable");
        fn = (PFN_RTL_ADD_FUNCTION_TABLE)MmGetSystemRoutineAddress(&name);
        resolved = TRUE;
    }
    return fn;
}

static PFN_RTL_DELETE_FUNCTION_TABLE ResolveRtlDeleteFunctionTable()
{
    static PFN_RTL_DELETE_FUNCTION_TABLE fn = NULL;
    static BOOLEAN resolved = FALSE;
    if (!resolved) {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, L"RtlDeleteFunctionTable");
        fn = (PFN_RTL_DELETE_FUNCTION_TABLE)MmGetSystemRoutineAddress(&name);
        resolved = TRUE;
    }
    return fn;
}

static PVOID FindKernelModuleBase(
    _In_z_ const char* ModuleName
)
{
    ULONG len = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &len);
    if (status != STATUS_INFO_LENGTH_MISMATCH || len == 0) {
        return NULL;
    }

#if (NTDDI_VERSION >= NTDDI_WIN10_RS5)
    PSYSTEM_MODULE_INFORMATION modInfo = (PSYSTEM_MODULE_INFORMATION)ExAllocatePool2(POOL_FLAG_NON_PAGED, len, TAG_MOD);
#else
    PSYSTEM_MODULE_INFORMATION modInfo = (PSYSTEM_MODULE_INFORMATION)ExAllocatePoolWithTag(NonPagedPoolNx, len, TAG_MOD);
#endif
    if (!modInfo) {
        return NULL;
    }

    status = ZwQuerySystemInformation(SystemModuleInformation, modInfo, len, &len);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(modInfo, TAG_MOD);
        return NULL;
    }

    PVOID foundBase = NULL;
    for (ULONG i = 0; i < modInfo->NumberOfModules; ++i) {
        PSYSTEM_MODULE_ENTRY entry = &modInfo->Modules[i];
        const char* name = (const char*)entry->FullPathName + entry->OffsetToFileName;
        if (AnsiEqualsInsensitive(name, ModuleName)) {
            foundBase = entry->ImageBase;
            break;
        }
    }

    ExFreePoolWithTag(modInfo, TAG_MOD);
    return foundBase;
}

static PVOID FindExportByName(
    _In_ PVOID ModuleBase,
    _In_z_ const char* ExportName
)
{
    PIMAGE_NT_HEADERS64 nt = ImageNtHeader64(ModuleBase);
    if (!nt) {
        return NULL;
    }

    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return NULL;
    }

    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ModuleBase + dir.VirtualAddress);
    PULONG names = (PULONG)((PUCHAR)ModuleBase + exp->AddressOfNames);
    PUSHORT ords = (PUSHORT)((PUCHAR)ModuleBase + exp->AddressOfNameOrdinals);
    PULONG funcs = (PULONG)((PUCHAR)ModuleBase + exp->AddressOfFunctions);

        for (ULONG i = 0; i < exp->NumberOfNames; ++i) {
            const char* name = (const char*)ModuleBase + names[i];
            if (AnsiEqualsInsensitive(name, ExportName)) {
                USHORT ordinal = ords[i];
                ULONG rva = funcs[ordinal];
                return (PUCHAR)ModuleBase + rva;
            }
        }

    return NULL;
}

static PVOID FindExportByOrdinal(
    _In_ PVOID ModuleBase,
    _In_ USHORT Ordinal
)
{
    PIMAGE_NT_HEADERS64 nt = ImageNtHeader64(ModuleBase);
    if (!nt) {
        return NULL;
    }

    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return NULL;
    }

    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)ModuleBase + dir.VirtualAddress);
    if (Ordinal < exp->Base) {
        return NULL;
    }

    ULONG index = (ULONG)(Ordinal - exp->Base);
    if (index >= exp->NumberOfFunctions) {
        return NULL;
    }

    PULONG funcs = (PULONG)((PUCHAR)ModuleBase + exp->AddressOfFunctions);
    ULONG rva = funcs[index];
    return (PUCHAR)ModuleBase + rva;
}

static PIMAGE_NT_HEADERS64 ImageNtHeader64(
    _In_ PVOID ImageBase
)
{
    if (!ImageBase) {
        return NULL;
    }

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ImageBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return NULL;
    }

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ImageBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return NULL;
    }

    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return NULL;
    }

    return nt;
}

static BOOLEAN AnsiEqualsInsensitive(
    _In_z_ const char* A,
    _In_z_ const char* B
)
{
    ANSI_STRING sa;
    ANSI_STRING sb;
    RtlInitAnsiString(&sa, A);
    RtlInitAnsiString(&sb, B);
    return (RtlCompareString(&sa, &sb, TRUE) == 0);
}
