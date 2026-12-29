#include "EfiGuardDxe.h"

#include <Library/BaseMemoryLib.h>

VOID* /*t_ImgArchStartBootApplication_XX*/ gOriginalBootmgfwImgArchStartBootApplication = NULL;
UINT8 gBootmgfwImgArchStartBootApplicationBackup[sizeof(gHookTemplate)] = { 0 };

VOID* /*t_ImgArchStartBootApplication_XX*/ gOriginalBootmgrImgArchStartBootApplication = NULL;
UINT8 gBootmgrImgArchStartBootApplicationBackup[sizeof(gHookTemplate)] = { 0 };


//
// Universal template bytes for a "faux call" inline hook
//
CONST UINT8 gHookTemplate[] =
{
#if defined(MDE_CPU_X64)
	0x48, 0xB8,										// mov rax,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,	// <addr>
#elif defined(MDE_CPU_IA32)
	0xB8,											// mov eax,
	0x00, 0x00, 0x00, 0x00,							// <addr>
#endif
	0x50,											// push [e|r]ax
	0xC3											// ret
};
#if defined(MDE_CPU_X64)
CONST UINTN gHookTemplateAddressOffset = 2;
#elif defined(MDE_CPU_IA32)
CONST UINTN gHookTemplateAddressOffset = 1;
#endif


// Signature for [bootmgfw|bootmgr]!ImgArch[Efi]StartBootApplication
STATIC CONST UINT8 SigImgArchStartBootApplication[] = {
	0x41, 0xB8, 0x09, 0x00, 0x00, 0xD0				// mov r8d, 0D0000009h
};


STATIC CONST EFI_GUID WcosMobileStartupObjectGuid = {
    0x01de5a27, 0x8705, 0x40db,
    { 0xba, 0xd6, 0x96, 0xfa, 0x51, 0x87, 0xd4, 0xa6 }
};

STATIC CONST EFI_GUID WcosMainOsObjectGuid = {
    0x7619dcc9, 0xfafe, 0x11d9,
    { 0xb4, 0x11, 0x00, 0x04, 0x76, 0xeb, 0xa2, 0x5f }
};

STATIC BOOLEAN WcosMobileStartupSeen = FALSE;
STATIC BOOLEAN WcosMainOsSeen       = FALSE;


//
// WCOS event observer — вызывается на КАЖДОЕ boot application, пока хук жив.
//
VOID
WcosObserveBootApplication(
	CONST EFI_GUID* AppGuid,
	INPUT_FILETYPE  FileType,
	CONST VOID*     ImageBase,
	UINT32          ImageSize,
	CONST PEFI_IMAGE_NT_HEADERS NtHeaders
	)
{
	if (AppGuid == NULL)
		return;

	// Этап 1: Mobile Startup
	if (CompareGuid(AppGuid, &WcosMobileStartupObjectGuid))
	{
		WcosMobileStartupSeen = TRUE;

		Print(L"[WCOS] Mobile Startup detected\r\n");
		Print(L"[WCOS] image type: %S, Base=0x%p, Size=0x%lx\r\n",
			FileTypeToString(FileType), ImageBase, ImageSize);
		Print(L"[WCOS] Continue normal boot, waiting for MainOS...\r\n");
		return;
	}

	// Этап 2: MainOS / Winload
	if (CompareGuid(AppGuid, &WcosMainOsObjectGuid))
	{
		WcosMainOsSeen = TRUE;

		Print(L"[WCOS] MainOS BCD object detected\r\n");

		if (WcosMobileStartupSeen)
			Print(L"[WCOS] Mobile Startup was observed earlier\r\n");

		Print(L"[WCOS] image type: %S, Base=0x%p, Size=0x%lx\r\n",
			FileTypeToString(FileType), ImageBase, ImageSize);

		// Диагностика: подтверждаем, что это действительно winload 26100
		if (FileType == WinloadEfi && NtHeaders != NULL)
		{
			UINT16 Major = 0, Minor = 0, Build = 0, Rev = 0;
			if (!EFI_ERROR(GetPeFileVersionInfo(ImageBase, &Major, &Minor, &Build, &Rev, NULL)))
			{
				Print(L"[WCOS] PE version: %u.%u.%u.%u\r\n", Major, Minor, Build, Rev);
				if (Build == 26100)
					Print(L"[WCOS] Confirmed: Winload 26100\r\n");
				else
					Print(L"[WCOS] WARNING: expected build 26100, got %u\r\n", Build);
			}
			else
			{
				Print(L"[WCOS] Could not read PE version info\r\n");
			}
		}
		else
		{
			Print(L"[WCOS] MainOS GUID, but FileType=%S (not WinloadEfi)\r\n",
				FileTypeToString(FileType));
		}
		return;
	}
}


//
// Re-install the inline hook after we temporarily restored the original bytes.
// Needed so that subsequent boot applications (MainOS after Mobile Startup) still hit us.
//
STATIC
VOID
ReinstallImgArchHook(
	IN VOID*  OriginalFunction,
	IN VOID*  HookAddress
	)
{
	CONST EFI_TPL Tpl = gBS->RaiseTPL(TPL_HIGH_LEVEL);

	// Backup is already filled from the first install; just put the faux-call back
	CopyWpMem(OriginalFunction, gHookTemplate, sizeof(gHookTemplate));
	CopyWpMem((UINT8*)OriginalFunction + gHookTemplateAddressOffset, (UINTN*)&HookAddress, sizeof(UINTN));

	gBS->RestoreTPL(Tpl);

	Print(L"[WCOS] Hook re-installed at 0x%p → 0x%p\r\n", OriginalFunction, HookAddress);
}


//
// Shared function called by [bootmgfw|bootmgr]!ImgArch[Efi]StartBootApplication hooks
//
STATIC
EFI_STATUS
EFIAPI
HookedBootManagerImgArchStartBootApplication(
	IN PBL_APPLICATION_ENTRY AppEntry,
	IN VOID* ImageBase,
	IN UINT32 ImageSize,
	IN UINT32 BootOption,
	OUT PBL_RETURN_ARGUMENTS ReturnArguments,
	IN VOID* /*t_ImgArchStartBootApplication_XX*/ OriginalFunction,
	IN CONST UINT8* OriginalFunctionBytes,
	IN VOID*  HookAddress          // адрес нашего хука (для re-install)
	)
{
	// Временно восстанавливаем оригинал, чтобы можно было безопасно вызвать его
	CopyWpMem(OriginalFunction, OriginalFunctionBytes, sizeof(gHookTemplate));

	// Clear the screen
	CONST INT32 OriginalAttribute = SetConsoleTextColour(EFI_GREEN, TRUE);

	// Get the PE headers
	CONST PEFI_IMAGE_NT_HEADERS NtHeaders = RtlpImageNtHeaderEx(ImageBase, ImageSize);
	INPUT_FILETYPE FileType = Unknown;
	BOOLEAN DoPatch = FALSE;
	BOOLEAN KeepHookAlive = TRUE;   // по умолчанию хук оставляем живым

	if (NtHeaders == NULL)
	{
		Print(L"\r\nHookedBootmanagerImgArchStartBootApplication: PE image at 0x%p with size 0x%lx is invalid!\r\nPress any key to continue anyway, or press ESC to reboot.\r\n",
			ImageBase, ImageSize);
		if (!WaitForKey())
		{
			gRT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
		}
		goto CallOriginal;
	}

	FileType = GetInputFileType(ImageBase, (UINTN)ImageSize);

	// ===== WCOS: наблюдаем КАЖДОЕ boot application =====
	if (AppEntry != NULL)
	{
		WcosObserveBootApplication(&AppEntry->Guid, FileType, ImageBase, ImageSize, NtHeaders);
	}

	// Mobile Startup — только наблюдаем, патч не делаем, хук ОБЯЗАН остаться
	if (AppEntry != NULL && CompareGuid(&AppEntry->Guid, &WcosMobileStartupObjectGuid))
	{
		Print(L"[WCOS] Mobile Startup → pass-through, keep hook alive\r\n");
		KeepHookAlive = TRUE;
		goto CallOriginal;
	}

	// MainOS GUID → это наш таргет
	if (AppEntry != NULL && CompareGuid(&AppEntry->Guid, &WcosMainOsObjectGuid))
	{
		Print(L"[WCOS] MainOS → treat as Winload target\r\n");

		// Если FileType не распознал — форсим
		if (FileType != WinloadEfi)
		{
			Print(L"[WCOS] FileType was %S, overriding to WinloadEfi\r\n", FileTypeToString(FileType));
		}

		DoPatch = TRUE;
		// После патча winload обычно управление уже не возвращается,
		// но на всякий случай хук можно не восстанавливать
		KeepHookAlive = FALSE;
	}
	else if (FileType == WinloadEfi || FileType == BootmgrEfi)
	{
		// Обычный (не-WCOS) путь
		DoPatch = TRUE;
		KeepHookAlive = FALSE;   // классическое поведение EfiGuard
	}
	else
	{
		// Чужое приложение — пропускаем, хук оставляем
		DEBUG((DEBUG_INFO, "HookedBootmanagerImgArchStartBootApplication: type %S — no patch\r\n",
			FileTypeToString(FileType)));
		KeepHookAlive = TRUE;
		goto CallOriginal;
	}

	// ===== Печать инфы и патч =====
	Print(L"[ %S!ImgArchStartBootApplication ]\r\n",
		(OriginalFunctionBytes == gBootmgrImgArchStartBootApplicationBackup ? L"bootmgr" : L"bootmgfw"));
	Print(L"ImageBase: 0x%p\r\n", ImageBase);
	Print(L"ImageSize: %lx\r\n", ImageSize);
	Print(L"File type: %S\r\n", FileTypeToString(FileType));
	Print(L"EntryPoint: 0x%p\r\n", ((UINT8*)ImageBase + HEADER_FIELD(NtHeaders, AddressOfEntryPoint)));
	Print(L"AppEntry:\r\n");
	Print(L"  Signature: %a\r\n", AppEntry->Signature);
	Print(L"  Flags: %lx\r\n", AppEntry->Flags);
	Print(L"  GUID: %08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x\r\n",
		AppEntry->Guid.Data1, AppEntry->Guid.Data2, AppEntry->Guid.Data3,
		AppEntry->Guid.Data4[0], AppEntry->Guid.Data4[1], AppEntry->Guid.Data4[2], AppEntry->Guid.Data4[3],
		AppEntry->Guid.Data4[4], AppEntry->Guid.Data4[5], AppEntry->Guid.Data4[6], AppEntry->Guid.Data4[7]);

	if (DoPatch)
	{
		if (FileType == WinloadEfi)
		{
			if (WcosMainOsSeen)
				Print(L"[WCOS] Calling PatchWinload for MainOS / Winload 26100\r\n");
			PatchWinload(ImageBase, NtHeaders);
		}
		else if (FileType == BootmgrEfi)
		{
			PatchBootManager(FileType, ImageBase, ImageSize);
		}
	}

CallOriginal:
	if (FileType == WinloadEfi || FileType == BootmgrEfi)
	{
		gST->ConOut->EnableCursor(gST->ConOut, FALSE);
		SetConsoleTextColour((UINTN)((OriginalAttribute >> 4) & 0x7), TRUE);
	}

	// Вызов оригинала
	CONST BOOLEAN VistaOrSevenBootManager = BootOption == MAX_UINT32;
	EFI_STATUS Status = VistaOrSevenBootManager
		? ((t_ImgArchStartBootApplication_Vista)OriginalFunction)(AppEntry, ImageBase, ImageSize, ReturnArguments)
		: ((t_ImgArchStartBootApplication_Eight)OriginalFunction)(AppEntry, ImageBase, ImageSize, BootOption, ReturnArguments);

	// ===== КЛЮЧЕВОЕ: если оригинал ВЕРНУЛСЯ и нам ещё нужен хук — ставим его обратно =====
	// (Mobile Startup, чужие приложения и т.д.)
	// Если оригинал НЕ вернулся (передал управление winload) — мы сюда просто не попадём.
	if (KeepHookAlive)
	{
		ReinstallImgArchHook(OriginalFunction, HookAddress);
	}

	return Status;
}


//
// bootmgfw Vista/7
//
STATIC
EFI_STATUS
EFIAPI
HookedBootmgfwImgArchEfiStartBootApplication_Vista(
	IN PBL_APPLICATION_ENTRY AppEntry,
	IN VOID* ImageBase,
	IN UINT32 ImageSize,
	OUT PBL_RETURN_ARGUMENTS ReturnArguments
	)
{
	return HookedBootManagerImgArchStartBootApplication(
		AppEntry, ImageBase, ImageSize, MAX_UINT32, ReturnArguments,
		gOriginalBootmgfwImgArchStartBootApplication,
		gBootmgfwImgArchStartBootApplicationBackup,
		(VOID*)&HookedBootmgfwImgArchEfiStartBootApplication_Vista);
}

//
// bootmgfw >= 8
//
STATIC
EFI_STATUS
EFIAPI
HookedBootmgfwImgArchStartBootApplication_Eight(
	IN PBL_APPLICATION_ENTRY AppEntry,
	IN VOID* ImageBase,
	IN UINT32 ImageSize,
	IN UINT32 BootOption,
	OUT PBL_RETURN_ARGUMENTS ReturnArguments
	)
{
	return HookedBootManagerImgArchStartBootApplication(
		AppEntry, ImageBase, ImageSize, BootOption, ReturnArguments,
		gOriginalBootmgfwImgArchStartBootApplication,
		gBootmgfwImgArchStartBootApplicationBackup,
		(VOID*)&HookedBootmgfwImgArchStartBootApplication_Eight);
}

//
// bootmgr Vista/7
//
STATIC
EFI_STATUS
EFIAPI
HookedBootmgrImgArchEfiStartBootApplication_Vista(
	IN PBL_APPLICATION_ENTRY AppEntry,
	IN VOID* ImageBase,
	IN UINT32 ImageSize,
	OUT PBL_RETURN_ARGUMENTS ReturnArguments
	)
{
	return HookedBootManagerImgArchStartBootApplication(
		AppEntry, ImageBase, ImageSize, MAX_UINT32, ReturnArguments,
		gOriginalBootmgrImgArchStartBootApplication,
		gBootmgrImgArchStartBootApplicationBackup,
		(VOID*)&HookedBootmgrImgArchEfiStartBootApplication_Vista);
}

//
// bootmgr >= 8
//
STATIC
EFI_STATUS
EFIAPI
HookedBootmgrImgArchStartBootApplication_Eight(
	IN PBL_APPLICATION_ENTRY AppEntry,
	IN VOID* ImageBase,
	IN UINT32 ImageSize,
	IN UINT32 BootOption,
	OUT PBL_RETURN_ARGUMENTS ReturnArguments
	)
{
	return HookedBootManagerImgArchStartBootApplication(
		AppEntry, ImageBase, ImageSize, BootOption, ReturnArguments,
		gOriginalBootmgrImgArchStartBootApplication,
		gBootmgrImgArchStartBootApplicationBackup,
		(VOID*)&HookedBootmgrImgArchStartBootApplication_Eight);
}


//
// Patches the Windows Boot Manager (bootmgfw.efi / bootmgr.efi)
//
EFI_STATUS
EFIAPI
PatchBootManager(
	IN INPUT_FILETYPE FileType,
	IN CONST VOID* ImageBase,
	IN UINTN ImageSize
	)
{
	if (gBootmgfwHandle == NULL)
		return EFI_NOT_STARTED;

	ASSERT(FileType == BootmgfwEfi || FileType == BootmgrEfi);

	CONST BOOLEAN PatchingBootmgrEfi = FileType == BootmgrEfi;
	CONST CHAR16* ShortFileName = PatchingBootmgrEfi ? L"bootmgr" : L"bootmgfw";
	CONST PEFI_IMAGE_NT_HEADERS NtHeaders = RtlpImageNtHeaderEx(ImageBase, ImageSize);
	EFI_STATUS Status;

	if (NtHeaders == NULL)
	{
		Status = EFI_LOAD_ERROR;
		Print(L"\r\nPatchBootManager: %S.efi PE image at 0x%p with size 0x%llx is invalid!\r\nPress any key to continue anyway, or press ESC to reboot.\r\n",
			ShortFileName, ImageBase, ImageSize);
		if (!WaitForKey())
		{
			gRT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
		}
		goto Exit;
	}

	UINT16 MajorVersion = 0, MinorVersion = 0, BuildNumber = 0, Revision = 0;
	Status = GetPeFileVersionInfo(ImageBase, &MajorVersion, &MinorVersion, &BuildNumber, &Revision, NULL);
	if (EFI_ERROR(Status))
		Print(L"\r\nPatchBootManager: WARNING: failed to obtain %S.efi version info. Status: %llx\r\n", ShortFileName, Status);
	else
	{
		Print(L"\r\nPatching %S.efi v%u.%u.%u.%u...\r\n", ShortFileName, MajorVersion, MinorVersion, BuildNumber, Revision);

		if (BuildNumber < 6001)
		{
			Print(L"\r\nPatchBootManager: ERROR: Unsupported %S.efi image version.\r\n"
				L"The minimum supported boot manager version is Windows Vista SP1.\r\n"
				L"It is recommended to use the Windows 10 boot manager even when running an older OS.\r\n", ShortFileName);
			Status = EFI_UNSUPPORTED;
			goto Exit;
		}
	}

	CONST CHAR16* FunctionName = BuildNumber >= 17134 ? L"ImgArchStartBootApplication" : L"ImgArchEfiStartBootApplication";
	CONST PEFI_IMAGE_SECTION_HEADER CodeSection = IMAGE_FIRST_SECTION(NtHeaders);
	UINT8* Found = NULL;
	Status = FindPattern(SigImgArchStartBootApplication,
							0xCC,
							sizeof(SigImgArchStartBootApplication),
							(UINT8*)ImageBase + CodeSection->VirtualAddress,
							CodeSection->SizeOfRawData,
							(VOID**)&Found);
	if (EFI_ERROR(Status))
	{
		Print(L"\r\nPatchBootManager: failed to find %S!%S signature. Status: %llx\r\n", ShortFileName, FunctionName, Status);
		goto Exit;
	}

	VOID **pOriginalAddress = PatchingBootmgrEfi ? &gOriginalBootmgrImgArchStartBootApplication : &gOriginalBootmgfwImgArchStartBootApplication;
	*pOriginalAddress = (VOID*)FindFunctionStart(ImageBase, NtHeaders, Found);
	CONST VOID* OriginalAddress = *pOriginalAddress;
	if (OriginalAddress == NULL)
	{
		Print(L"\r\nPatchBootManager: failed to find %S!%S function start [signature at 0x%p].\r\n", ShortFileName, FunctionName, (VOID*)Found);
		Status = EFI_NOT_FOUND;
		goto Exit;
	}

	VOID* HookAddress;
	if (BuildNumber < 9200)
		HookAddress = PatchingBootmgrEfi ? (VOID*)&HookedBootmgrImgArchEfiStartBootApplication_Vista : (VOID*)&HookedBootmgfwImgArchEfiStartBootApplication_Vista;
	else
		HookAddress = PatchingBootmgrEfi ? (VOID*)&HookedBootmgrImgArchStartBootApplication_Eight : (VOID*)&HookedBootmgfwImgArchStartBootApplication_Eight;

	UINT8* BackupAddress = PatchingBootmgrEfi ? gBootmgrImgArchStartBootApplicationBackup : gBootmgfwImgArchStartBootApplicationBackup;

	Print(L"\r\nFound %S!%S at 0x%p.\r\n", ShortFileName, FunctionName, (VOID*)OriginalAddress);
	Print(L"Hooked%S%S at 0x%p.\r\n", (PatchingBootmgrEfi ? L"Bootmgr" : L"Bootmgfw"), FunctionName, HookAddress);

	CONST EFI_TPL Tpl = gBS->RaiseTPL(TPL_HIGH_LEVEL);

	CopyMem(BackupAddress, (VOID*)OriginalAddress, sizeof(gHookTemplate));
	CopyWpMem((VOID*)OriginalAddress, gHookTemplate, sizeof(gHookTemplate));
	CopyWpMem((UINT8*)OriginalAddress + gHookTemplateAddressOffset, (UINTN*)&HookAddress, sizeof(UINTN));

	gBS->RestoreTPL(Tpl);

	PatchImgpValidateImageHash(FileType, ImageBase, NtHeaders);

	if (BuildNumber >= 7600)
	{
		PatchImgpFilterValidationFailure(FileType, ImageBase, NtHeaders);
	}

Exit:
	if (EFI_ERROR(Status))
	{
		Print(L"\r\nPress any key to continue anyway, or press ESC to reboot.\r\n");
		if (!WaitForKey())
		{
			gRT->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
		}
	}
	else
	{
		Print(L"Successfully patched %S!%S.\r\n", ShortFileName, FunctionName);
		RtlSleep(2000);

		if (gDriverConfig.WaitForKeyPress)
		{
			Print(L"\r\nPress any key to continue.\r\n");
			WaitForKey();
		}
	}

	return EFI_SUCCESS;
}
