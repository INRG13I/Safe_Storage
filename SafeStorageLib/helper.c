#include "helper.h"

 BOOLEAN IsUsernameValid(const char* username, uint16_t length){
    if (username == NULL)
        return FALSE;

    if (length < 5 || length > 10)
        return FALSE;

    for (uint16_t i = 0; i < length; ++i)
    {
        char c = username[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return FALSE;
    }
    return TRUE;
}


 BOOLEAN IsPasswordValid(const char* password, uint16_t length)
{
    if (password == NULL)
        return FALSE;

    if (length < 5)
        return FALSE;

    BOOLEAN hasDigit = FALSE;
    BOOLEAN hasLower = FALSE;
    BOOLEAN hasUpper = FALSE;
    BOOLEAN hasSpecial = FALSE;

    for (uint16_t i = 0; i < length; ++i){
        char c = password[i];

        if (c >= '0' && c <= '9'){
            hasDigit = TRUE;
        }
        else if (c >= 'a' && c <= 'z'){
            hasLower = TRUE;
        }
        else if (c >= 'A' && c <= 'Z'){
            hasUpper = TRUE;
        }
        else if (c == '!' || c == '@' || c == '#' || c == '$' || c == '%' || c == '^' || c == '&'){
            hasSpecial = TRUE;
        }
        else{
            // Any other character is NOT allowed.
            return FALSE;
        }
    }

    return (hasDigit && hasLower && hasUpper && hasSpecial);
}

 NTSTATUS ComputePasswordSha256(
     const char* password,
     uint16_t    passwordLength,
     const BYTE* salt,
     ULONG       saltLength,
     BYTE        outHash[SHA256_HASH_SIZE]
 )
 {
     if (password == NULL || outHash == NULL ||
         passwordLength == 0 || salt == NULL || saltLength == 0) {
         return STATUS_INVALID_PARAMETER;
     }

     BCRYPT_ALG_HANDLE  hAlg = NULL;
     BCRYPT_HASH_HANDLE hHash = NULL;
     NTSTATUS           status;

     status = BCryptOpenAlgorithmProvider(
         &hAlg,
         BCRYPT_SHA256_ALGORITHM,
         NULL,
         0
     );
     if (!BCRYPT_SUCCESS(status)) {
         goto Cleanup;
     }

     status = BCryptCreateHash(
         hAlg,
         &hHash,
         NULL,
         0,
         NULL,
         0,
         0
     );
     if (!BCRYPT_SUCCESS(status)) {
         goto Cleanup;
     }

     // First hash the salt, then the password
     status = BCryptHashData(
         hHash,
         (PUCHAR)salt,
         saltLength,
         0
     );
     if (!BCRYPT_SUCCESS(status)) {
         goto Cleanup;
     }

     status = BCryptHashData(
         hHash,
         (PUCHAR)password,
         (ULONG)passwordLength,
         0
     );
     if (!BCRYPT_SUCCESS(status)) {
         goto Cleanup;
     }

     status = BCryptFinishHash(
         hHash,
         outHash,
         SHA256_HASH_SIZE,
         0
     );

 Cleanup:
     if (hHash != NULL) {
         BCryptDestroyHash(hHash);
     }
     if (hAlg != NULL) {
         BCryptCloseAlgorithmProvider(hAlg, 0);
     }

     return status;
 }

 void BytesToHex(const BYTE* hash, DWORD hashLen, char* outHex)
 {
     static const char hexDigits[] = "0123456789abcdef";

     for (DWORD i = 0; i < hashLen; ++i) {
         outHex[i * 2] = hexDigits[hash[i] >> 4];
         outHex[i * 2 + 1] = hexDigits[hash[i] & 0x0F];
     }
     outHex[hashLen * 2] = '\0';
 }

 NTSTATUS CheckUserExistsInFile(const char* usersFilePath, const char* username, uint16_t usernameLength, BOOLEAN* outExists){
    HANDLE hFile = INVALID_HANDLE_VALUE;
    LARGE_INTEGER fileSizeLi;
    DWORD fileSize = 0;
    char* buffer = NULL;
    DWORD bytesRead = 0;
    NTSTATUS status = STATUS_SUCCESS;

    if (outExists == NULL)
        return STATUS_INVALID_PARAMETER;

    *outExists = FALSE;

    hFile = CreateFileA(usersFilePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE){
        DWORD gle = GetLastError();
        if (gle == ERROR_FILE_NOT_FOUND){
            // No users.txt no existing users.
            return STATUS_SUCCESS;
        }
        return STATUS_UNSUCCESSFUL;
    }

    if (!GetFileSizeEx(hFile, &fileSizeLi)){
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    if (fileSizeLi.QuadPart == 0){
        status = STATUS_SUCCESS;
        goto Cleanup;
    }

    if (fileSizeLi.QuadPart > 0x7FFFFFFF){
        status = STATUS_FILE_TOO_LARGE;
        goto Cleanup;
    }

    fileSize = (DWORD)fileSizeLi.QuadPart;

    buffer = (char*)malloc(fileSize + 1);
    if (buffer == NULL){
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    if (!ReadFile(hFile, buffer, fileSize, &bytesRead, NULL) || bytesRead != fileSize){
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    buffer[fileSize] = '\0';

    char* context = NULL;
    char* line = strtok_s(buffer, "\r\n", &context);
    while (line != NULL){
        size_t lineLen = strlen(line);

        if (lineLen > usernameLength && line[usernameLength] == '|'){
            if (strncmp(line, username, usernameLength) == 0){
                *outExists = TRUE;
                break;
            }
        }

        line = strtok_s(NULL, "\r\n", &context);
    }

Cleanup:
    if (buffer != NULL)
        free(buffer);
    if (hFile != INVALID_HANDLE_VALUE)
        CloseHandle(hFile);

    return status;
}

 NTSTATUS BuildAppRelativePath(
     const char* appDir,
     const char* leafName,
     char** outPath
 )
 {
     if (outPath == NULL) {
         return STATUS_INVALID_PARAMETER;
     }

     *outPath = NULL;

     if (appDir == NULL || leafName == NULL) {
         return STATUS_INVALID_PARAMETER;
     }

     HRESULT hr;
     size_t appDirLen = 0;
     size_t leafLen = 0;

     hr = StringCchLengthA(appDir, STRSAFE_MAX_CCH, &appDirLen);
     if (FAILED(hr)) {
         return STATUS_UNSUCCESSFUL;
     }

     hr = StringCchLengthA(leafName, STRSAFE_MAX_CCH, &leafLen);
     if (FAILED(hr)) {
         return STATUS_UNSUCCESSFUL;
     }

                        // appDir +'\'+ leafName+'\0' 
     size_t totalSize = appDirLen + 1 + leafLen +  1  ;

     char* path = (char*)malloc(totalSize);
     if (path == NULL) {
         return STATUS_INSUFFICIENT_RESOURCES;
     }

     hr = StringCchPrintfA(path, totalSize, "%s\\%s", appDir, leafName);
     if (FAILED(hr)) {
         free(path);
         return STATUS_UNSUCCESSFUL;
     }

     *outPath = path;
     return STATUS_SUCCESS;
 }

 NTSTATUS EnsureUsersDirectoryExists(
    const char* appDir,
    char** outUsersDirPath
)
{
    if (appDir == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status;
    char* usersDirPath = NULL;

    status = BuildAppRelativePath(appDir, "users", &usersDirPath);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR pSd = NULL;
    
    if (!CreateSecureAttributes(&sa, &pSd)) {
        free(usersDirPath);
        return STATUS_UNSUCCESSFUL;
    }

    if (!CreateDirectoryA(usersDirPath, &sa)) {
        DWORD gle = GetLastError();
        if (gle != ERROR_ALREADY_EXISTS) {
            free(usersDirPath);
            FreeSecureAttributes(pSd);
            return STATUS_UNSUCCESSFUL;
        }
    }

    FreeSecureAttributes(pSd); 

    if (outUsersDirPath != NULL) {
        *outUsersDirPath = usersDirPath;
    }
    else {
        free(usersDirPath);
    }

    return STATUS_SUCCESS;
}

 BOOLEAN IsSubmissionNameValid(const char* name, uint16_t length)
 {
     if (name == NULL || length == 0) {
         return FALSE;
     }

     // "Smash your head into the keyboard names" (trademark symbol) shall not pass
     if (length > 64) {
         return FALSE;
     }

     for (uint16_t i = 0; i < length; ++i) {
         char c = name[i];

         // Allow only [A-Za-z0-9_-]
         if (!((c >= 'a' && c <= 'z') ||
             (c >= 'A' && c <= 'Z') ||
             (c >= '0' && c <= '9') ||
             c == '_' ||
             c == '-')) {
             return FALSE;
         }
     }

     return TRUE;
 }

 static DWORD WINAPI
     FileCopyWorkerThread(LPVOID lpParameter)
 {
     FILE_COPY_THREAD_CTX* ctx = (FILE_COPY_THREAD_CTX*)lpParameter;
     FILE_COPY_SHARED* shared = ctx->Shared;

     const ULONGLONG fileSize = (ULONGLONG)shared->FileSize.QuadPart;
     const DWORD     chunkSize = shared->ChunkSize;
     const DWORD     threadIndex = ctx->ThreadIndex;
     const DWORD     threadCount = ctx->ThreadCount;

     if (fileSize == 0 || chunkSize == 0 || threadCount == 0) {
         free(ctx);
         return 0;
     }

     const ULONGLONG totalChunks = (fileSize + chunkSize - 1) / chunkSize;

     BYTE* buffer = (BYTE*)malloc(chunkSize);
     if (buffer == NULL) {
         if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
             shared->Status = STATUS_INSUFFICIENT_RESOURCES;
         }
         free(ctx);
         return 0;
     }

     // One event per thread, reused for both read and write
     HANDLE hEvent = CreateEventA(NULL, TRUE, FALSE, NULL); // manual-reset, non-signaled
     if (hEvent == NULL) {
         if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
             shared->Status = STATUS_UNSUCCESSFUL;
         }
         SecureZeroMemory(buffer, shared->ChunkSize);
         free(buffer);
         free(ctx);
         return 0;
     }

     for (ULONGLONG chunkIndex = threadIndex;
         chunkIndex < totalChunks;
         chunkIndex += threadCount)
     {
         if (shared->ErrorFlag) {
             break;
         }

         ULONGLONG offset = chunkIndex * chunkSize;
         DWORD     bytesToCopy = 0;

         if (offset + chunkSize <= fileSize) {
             bytesToCopy = chunkSize;
         }
         else {
             bytesToCopy = (DWORD)(fileSize - offset);
         }

         // READ at fixed offset (OVERLAPPED, no shared file pointer)
         ResetEvent(hEvent);
         OVERLAPPED ovRead;
         ZeroMemory(&ovRead, sizeof(ovRead));
         ovRead.Offset = (DWORD)(offset & 0xFFFFFFFFULL);
         ovRead.OffsetHigh = (DWORD)(offset >> 32);
         ovRead.hEvent = hEvent;

         DWORD bytesRead = 0;
         BOOL  ok = ReadFile(
             ctx->hSrc,
             buffer,
             bytesToCopy,
             &bytesRead,
             &ovRead
         );

         if (!ok) {
             DWORD gle = GetLastError();
             if (gle != ERROR_IO_PENDING) {
                 if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
                     shared->Status = STATUS_UNSUCCESSFUL;
                 }
                 break;
             }

             // Wait for completion
             if (!GetOverlappedResult(ctx->hSrc, &ovRead, &bytesRead, TRUE)) {
                 if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
                     shared->Status = STATUS_UNSUCCESSFUL;
                 }
                 break;
             }
         }

         if (bytesRead != bytesToCopy) {
             if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
                 shared->Status = STATUS_UNSUCCESSFUL;
             }
             break;
         }

         // WRITE at the same fixed offset (OVERLAPPED as well)
         ResetEvent(hEvent);
         OVERLAPPED ovWrite;
         ZeroMemory(&ovWrite, sizeof(ovWrite));
         ovWrite.Offset = (DWORD)(offset & 0xFFFFFFFFULL);
         ovWrite.OffsetHigh = (DWORD)(offset >> 32);
         ovWrite.hEvent = hEvent;

         DWORD bytesWritten = 0;
         ok = WriteFile(
             ctx->hDst,
             buffer,
             bytesToCopy,
             &bytesWritten,
             &ovWrite
         );

         if (!ok) {
             DWORD gle = GetLastError();
             if (gle != ERROR_IO_PENDING) {
                 if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
                     shared->Status = STATUS_UNSUCCESSFUL;
                 }
                 break;
             }

             if (!GetOverlappedResult(ctx->hDst, &ovWrite, &bytesWritten, TRUE)) {
                 if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
                     shared->Status = STATUS_UNSUCCESSFUL;
                 }
                 break;
             }
         }

         if (bytesWritten != bytesToCopy) {
             if (InterlockedCompareExchange(&shared->ErrorFlag, 1, 0) == 0) {
                 shared->Status = STATUS_UNSUCCESSFUL;
             }
             break;
         }
     }

     SecureZeroMemory(buffer, shared->ChunkSize);
     free(buffer);

     if (hEvent != NULL) {
         CloseHandle(hEvent);
     }

     free(ctx);
     return 0;
 }

 NTSTATUS
     CopyFileWithThreadPool(
         HANDLE         hSrcBase,
         HANDLE         hDstBase,
         LARGE_INTEGER  fileSize
     )
 {
     if (hSrcBase == INVALID_HANDLE_VALUE ||
         hDstBase == INVALID_HANDLE_VALUE) {
         return STATUS_INVALID_PARAMETER;
     }

     if (fileSize.QuadPart < 0 ||
         (ULONGLONG)fileSize.QuadPart > SAFESTORAGE_COPY_MAX_FILE_SIZE) {
         return STATUS_FILE_TOO_LARGE;
     }

     FILE_COPY_SHARED shared;
     ZeroMemory(&shared, sizeof(shared));
     shared.FileSize = fileSize;
     shared.ChunkSize = SAFESTORAGE_COPY_CHUNK_SIZE;
     shared.ErrorFlag = 0;
     shared.Status = STATUS_SUCCESS;

     HANDLE threads[SAFESTORAGE_COPY_THREAD_COUNT] = { 0 };
     HANDLE srcHandles[SAFESTORAGE_COPY_THREAD_COUNT] = { 0 };
     HANDLE dstHandles[SAFESTORAGE_COPY_THREAD_COUNT] = { 0 };
     DWORD  createdThreads = 0;

     NTSTATUS status = STATUS_SUCCESS;
     HANDLE   hProcess = GetCurrentProcess();

     // Duplicate source/dest handles for each worker thread.
     for (DWORD i = 0; i < SAFESTORAGE_COPY_THREAD_COUNT; ++i) {
         if (!DuplicateHandle(
             hProcess,
             hSrcBase,
             hProcess,
             &srcHandles[i],
             0,
             FALSE,
             DUPLICATE_SAME_ACCESS))
         {
             status = STATUS_UNSUCCESSFUL;
             goto Cleanup;
         }

         if (!DuplicateHandle(
             hProcess,
             hDstBase,
             hProcess,
             &dstHandles[i],
             0,
             FALSE,
             DUPLICATE_SAME_ACCESS))
         {
             status = STATUS_UNSUCCESSFUL;
             goto Cleanup;
         }
     }

     //Worker threads deployed
     for (DWORD t = 0; t < SAFESTORAGE_COPY_THREAD_COUNT; ++t) {
         FILE_COPY_THREAD_CTX* ctx =
             (FILE_COPY_THREAD_CTX*)malloc(sizeof(FILE_COPY_THREAD_CTX));
         if (ctx == NULL) {
             status = STATUS_INSUFFICIENT_RESOURCES;
             break;
         }

         ctx->hSrc = srcHandles[t];
         ctx->hDst = dstHandles[t];
         ctx->ThreadIndex = t;
         ctx->ThreadCount = SAFESTORAGE_COPY_THREAD_COUNT;
         ctx->Shared = &shared;

         HANDLE hThread = CreateThread(
             NULL,
             0,
             FileCopyWorkerThread,
             ctx,
             0,
             NULL
         );
         if (hThread == NULL) {
             free(ctx);
             status = STATUS_UNSUCCESSFUL;
             break;
         }

         threads[createdThreads++] = hThread;
     }

     if (createdThreads == 0) {
         if (NT_SUCCESS(status)) {
             status = STATUS_UNSUCCESSFUL;
         }
         goto Cleanup;
     }

     WaitForMultipleObjects(createdThreads, threads, TRUE, INFINITE);

     if (shared.ErrorFlag && !NT_SUCCESS(shared.Status)) {
         status = shared.Status;
     }

 Cleanup:
     for (DWORD i = 0; i < createdThreads; ++i) {
         if (threads[i] != NULL) {
             CloseHandle(threads[i]);
         }
     }

     for (DWORD i = 0; i < SAFESTORAGE_COPY_THREAD_COUNT; ++i) {
         if (srcHandles[i] != NULL) {
             CloseHandle(srcHandles[i]);
         }
         if (dstHandles[i] != NULL) {
             CloseHandle(dstHandles[i]);
         }
     }

     return status;
 }\

BOOLEAN HasParentDirectorySegment(const char* path)
 {
     if (path == NULL) {
         return FALSE;
     }

     for (size_t i = 0; path[i] != '\0'; ++i) {
         if (path[i] == '.' && path[i + 1] == '.') {
             char prev = (i == 0) ? '\0' : path[i - 1];
             char next = path[i + 2];

             BOOLEAN prevIsSepOrStart =
                 (prev == '\0' || prev == '\\' || prev == '/');
             BOOLEAN nextIsSepOrEnd =
                 (next == '\0' || next == '\\' || next == '/');

             if (prevIsSepOrStart && nextIsSepOrEnd) {
                 return TRUE;
             }
         }
     }

     return FALSE;
 }

BOOLEAN ConstantTimeEqual(
    const char* a,
    const char* b,
    size_t      len
)
{
    unsigned char diff = 0;

    for (size_t i = 0; i < len; ++i) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }

    return (diff == 0);
}

unsigned char ToLowerAscii(
    unsigned char c
)
{
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c - 'A' + 'a');
    }
    return c;
}

BOOLEAN
ConstantTimeEqualCaseInsensitive(
    const char* a,
    const char* b,
    size_t      len
)
{
    unsigned char diff = 0;

    for (size_t i = 0; i < len; ++i) {
        unsigned char ca = ToLowerAscii((unsigned char)a[i]);
        unsigned char cb = ToLowerAscii((unsigned char)b[i]);
        diff |= (unsigned char)(ca ^ cb);
    }

    return (diff == 0);
}
NTSTATUS GeneratePasswordSalt(BYTE outSalt[PASSWORD_SALT_SIZE])
{
    if (outSalt == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    // Use system RNGsus
    NTSTATUS status = BCryptGenRandom(
        NULL,                           // use system-preferred RNG
        outSalt,
        PASSWORD_SALT_SIZE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG
    );

    return status;
}

BOOLEAN HexToBytes(const char* hex, DWORD hexLen, BYTE* outBuf, DWORD outBufLen)
{
    if (hex == NULL || outBuf == NULL) {
        return FALSE;
    }
    if (hexLen % 2 != 0) {
        return FALSE;
    }
    if (outBufLen < (hexLen / 2)) {
        return FALSE;
    }

    for (DWORD i = 0; i < hexLen / 2; ++i) {
        char c1 = hex[2 * i];
        char c2 = hex[2 * i + 1];
        int v1, v2;

        if (c1 >= '0' && c1 <= '9') v1 = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') v1 = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') v1 = c1 - 'A' + 10;
        else return FALSE;

        if (c2 >= '0' && c2 <= '9') v2 = c2 - '0';
        else if (c2 >= 'a' && c2 <= 'f') v2 = c2 - 'a' + 10;
        else if (c2 >= 'A' && c2 <= 'F') v2 = c2 - 'A' + 10;
        else return FALSE;

        outBuf[i] = (BYTE)((v1 << 4) | v2);
    }

    return TRUE;
}

BOOLEAN CreateSecureAttributes(SECURITY_ATTRIBUTES* sa, PSECURITY_DESCRIPTOR* pSd)
{
    if (sa == NULL || pSd == NULL) return FALSE;

    // SDDL String explanation:
    // D: = DACL (Discretionary Access Control List)
    // (A;OICI;GA;;;BA) = Allow (A), Object Inherit (OI), Container Inherit (CI), Generic All (GA) for Built-in Admins (BA)
    // (A;OICI;GA;;;SY) = Allow, Inheritable, Generic All for Local System (SY)
    // (A;OICI;GA;;;CO) = Allow, Inheritable, Generic All for Creator Owner (CO)
    const char* sddl = "D:(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)(A;OICI;GA;;;CO)";

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
        sddl, 
        SDDL_REVISION_1, 
        pSd, 
        NULL)) 
    {
        return FALSE;
    }

    sa->nLength = sizeof(SECURITY_ATTRIBUTES);
    sa->lpSecurityDescriptor = *pSd;
    sa->bInheritHandle = FALSE; // Do not inherit handles to child processes

    return TRUE;
}

void FreeSecureAttributes(PSECURITY_DESCRIPTOR sd)
{
    if (sd != NULL) {
        LocalFree(sd);
    }
}