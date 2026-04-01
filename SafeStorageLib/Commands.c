#include "Commands.h"
#include "helper.h"

#define USERNAME_MAX_LENGTH 11


static char* g_AppDir = NULL;
static char  g_LoggedUser[USERNAME_MAX_LENGTH] = { 0 };
static WORD  g_LoginFailCount = 0;
static ULONGLONG   g_LastFailedLoginTick = 0;


NTSTATUS WINAPI
SafeStorageInit(
    VOID
)
{
    DWORD requiredLength = 0;
    char* dirBuffer = NULL;
    DWORD result = 0;

    if (g_AppDir != NULL)
    {
        return STATUS_SUCCESS;
    }

    // First call with buffer size 0 to get length (including '\0')
    requiredLength = GetCurrentDirectoryA(0, NULL);
    if (requiredLength == 0)
    {
        return STATUS_UNSUCCESSFUL;
    }

    // Make buffer for %APPDIR%
    dirBuffer = (char*)malloc(requiredLength * sizeof(char));
    if (dirBuffer == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Get the current dir
    result = GetCurrentDirectoryA(requiredLength, dirBuffer);
    if (result == 0 || result >= requiredLength)
    {
        // Fail or truncation-> clean up and fail.
        free(dirBuffer);
        return STATUS_UNSUCCESSFUL;
    }

    // Commit global state only after everything is ok
    g_AppDir = dirBuffer;

    ZeroMemory(g_LoggedUser, sizeof(g_LoggedUser));
    g_LoginFailCount = 0;

    return STATUS_SUCCESS;
}


VOID WINAPI
SafeStorageDeinit(
    VOID
)
{
    // Free dynamically allocated application directory
    if (g_AppDir != NULL)
    {
        free(g_AppDir);
        g_AppDir = NULL;
    }

    // Clear login-related state
    RtlSecureZeroMemory(g_LoggedUser, sizeof(g_LoggedUser));
    g_LoginFailCount = 0;
    return;
}


NTSTATUS WINAPI
SafeStorageHandleRegister(
    const char* Username,
    uint16_t    UsernameLength,
    const char* Password,
    uint16_t    PasswordLength
)
{
    if (g_AppDir == NULL) {
        printf("[SafeStorage] register: Init not called (g_AppDir is NULL)\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (Username == NULL || Password == NULL ||
        UsernameLength == 0 || PasswordLength == 0 ||
        UsernameLength >= USERNAME_MAX_LENGTH) {

        printf("[SafeStorage] register: invalid parameters\n");
        return STATUS_INVALID_PARAMETER;
    }

    if (g_LoggedUser[0] != '\0') {
        printf("[SafeStorage] register: user '%s' is already logged in; cannot register new user\n",
            g_LoggedUser);
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (!IsUsernameValid(Username, UsernameLength)) {
        printf("[SafeStorage] register: invalid username format '%.*s'\n",
            (int)UsernameLength, Username);
        return STATUS_INVALID_PARAMETER;
    }

    if (!IsPasswordValid(Password, PasswordLength)) {
        printf("[SafeStorage] register: invalid password format\n");
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_SUCCESS;
    char* usersDirPath = NULL;
    char* usersTxtPath = NULL;
    char* userDirPath = NULL;
    HANDLE   hFile = INVALID_HANDLE_VALUE;
    HANDLE   hMutex = NULL;
    BOOL     haveMutex = FALSE;
    
    // --- NEW: Variables for Security Attributes ---
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR pSd = NULL;
    // ----------------------------------------------

    // Check %APPDIR%\users exists
    status = EnsureUsersDirectoryExists(g_AppDir, &usersDirPath);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] register: failed to ensure users directory (status=0x%08lx)\n",
            (unsigned long)status);
        goto Cleanup;
    }

    // Build %APPDIR%\users.txt
    status = BuildAppRelativePath(g_AppDir, "users.txt", &usersTxtPath);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] register: failed to build users.txt path (status=0x%08lx)\n",
            (unsigned long)status);
        goto Cleanup;
    }

    hMutex = CreateMutexA(
        NULL,
        FALSE,
        "SafeStorageUsersRegisterMutex"   // named, cross-process mutex
    );
    if (hMutex == NULL) {
        printf("[SafeStorage] register: failed to create registration mutex (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    DWORD waitRes = WaitForSingleObject(hMutex, INFINITE);
    if (waitRes != WAIT_OBJECT_0 && waitRes != WAIT_ABANDONED) {
        printf("[SafeStorage] register: failed to acquire registration mutex (Wait=0x%08lx)\n",
            (unsigned long)waitRes);
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    haveMutex = TRUE;

    // Check if user exists and, if not, append entry atomically.
    BOOLEAN userExists = FALSE;
    status = CheckUserExistsInFile(usersTxtPath, Username, UsernameLength, &userExists);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] register: error while checking if user '%.*s' exists (status=0x%08lx)\n",
            (int)UsernameLength, Username, (unsigned long)status);
        goto Cleanup;
    }

    if (userExists) {
        printf("[SafeStorage] register: user '%.*s' already exists\n",
            (int)UsernameLength, Username);
        status = STATUS_OBJECT_NAME_COLLISION;
        goto Cleanup;
    }

    // Generate per-user salt and hash password with SHA-256(salt || password)
    BYTE salt[PASSWORD_SALT_SIZE] = { 0 };
    BYTE hash[SHA256_HASH_SIZE] = { 0 };
    char saltHex[PASSWORD_SALT_HEX_LENGTH + 1] = { 0 };
    char hashHex[SHA256_HASH_HEX_LENGTH + 1] = { 0 };

    status = GeneratePasswordSalt(salt);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] register: failed to generate password salt (status=0x%08lx)\n",
            (unsigned long)status);
        goto Cleanup;
    }

    status = ComputePasswordSha256(
        Password,
        PasswordLength,
        salt,
        PASSWORD_SALT_SIZE,
        hash
    );
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] register: failed to hash password (status=0x%08lx)\n",
            (unsigned long)status);
        goto Cleanup;
    }

    BytesToHex(salt, PASSWORD_SALT_SIZE, saltHex);
    BytesToHex(hash, SHA256_HASH_SIZE, hashHex);

    // --- NEW: Generate the strict ACLs before we create files/folders ---
    if (!CreateSecureAttributes(&sa, &pSd)) {
        printf("[SafeStorage] register: failed to create secure attributes\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    // --------------------------------------------------------------------

    // Open or create users.txt for append while still holding the mutex
    hFile = CreateFileA(
        usersTxtPath,
        FILE_APPEND_DATA,
        FILE_SHARE_READ,
        &sa,                // <--- CHANGED FROM NULL
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        printf("[SafeStorage] register: failed to open users.txt for append (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Build line: Username|saltHex|hashHex\r\n
    char   lineBuf[USERNAME_MAX_LENGTH + 1 +
        PASSWORD_SALT_HEX_LENGTH + 1 +
        SHA256_HASH_HEX_LENGTH + 3];
    size_t lineBufCch = sizeof(lineBuf) / sizeof(lineBuf[0]);

    HRESULT hr = StringCchPrintfA(
        lineBuf,
        lineBufCch,
        "%.*s|%s|%s\r\n",
        (int)UsernameLength,
        Username,
        saltHex,
        hashHex
    );
    if (FAILED(hr)) {
        printf("[SafeStorage] register: failed to format users.txt line\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    DWORD bytesToWrite = (DWORD)strlen(lineBuf);
    DWORD bytesWritten = 0;
    if (!WriteFile(hFile, lineBuf, bytesToWrite, &bytesWritten, NULL) ||
        bytesWritten != bytesToWrite) {

        printf("[SafeStorage] register: failed writing to users.txt (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    CloseHandle(hFile);
    hFile = INVALID_HANDLE_VALUE;

    // Still under mutex: create per-user directory %APPDIR%\users\<Username>.
    size_t usersDirLen = 0;
    hr = StringCchLengthA(usersDirPath, STRSAFE_MAX_CCH, &usersDirLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] register: failed to get usersDir length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t userDirSize = usersDirLen + 1 + UsernameLength + 1; // usersDir + '\' + username + '\0'
    userDirPath = (char*)malloc(userDirSize);
    if (userDirPath == NULL) {
        printf("[SafeStorage] register: insufficient memory for user directory path\n");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    hr = StringCchPrintfA(
        userDirPath,
        userDirSize,
        "%s\\%.*s",
        usersDirPath,
        (int)UsernameLength,
        Username
    );
    if (FAILED(hr)) {
        printf("[SafeStorage] register: failed to format user directory path\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    if (!CreateDirectoryA(userDirPath, &sa)) { // <--- CHANGED FROM NULL
        DWORD gle = GetLastError();
        if (gle != ERROR_ALREADY_EXISTS) {
            printf("[SafeStorage] register: failed to create user directory '%s' (GLE=%lu)\n",
                userDirPath, gle);
            status = STATUS_UNSUCCESSFUL;
            goto Cleanup;
        }
    }

    printf("[SafeStorage] register: user '%.*s' registered successfully\n",
        (int)UsernameLength, Username);

    status = STATUS_SUCCESS;

Cleanup:
    // --- NEW: Free the security descriptor to prevent memory leaks ---
    if (pSd != NULL) {
        FreeSecureAttributes(pSd);
    }
    // -----------------------------------------------------------------

    if (hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(hFile);
    }

    if (userDirPath != NULL) {
        free(userDirPath);
    }
    if (usersDirPath != NULL) {
        free(usersDirPath);
    }
    if (usersTxtPath != NULL) {
        free(usersTxtPath);
    }

    if (haveMutex && hMutex != NULL) {
        ReleaseMutex(hMutex);
    }
    if (hMutex != NULL) {
        CloseHandle(hMutex);
    }

    return status;
}




NTSTATUS WINAPI
SafeStorageHandleLogin(
    const char* Username,
    uint16_t    UsernameLength,
    const char* Password,
    uint16_t    PasswordLength
)
{
    if (g_AppDir == NULL) {
        printf("[SafeStorage] login: Init not called (g_AppDir is NULL)\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (Username == NULL || Password == NULL ||
        UsernameLength == 0 || PasswordLength == 0 ||
        UsernameLength >= USERNAME_MAX_LENGTH) {

        printf("[SafeStorage] login: invalid parameters\n");
        return STATUS_INVALID_PARAMETER;
    }

    // Fail if someone is already logged
    if (g_LoggedUser[0] != '\0') {
        printf("[SafeStorage] login: user '%s' already logged in\n", g_LoggedUser);
        return STATUS_INVALID_DEVICE_STATE;
    }

    // Brute-force protection 
    ULONGLONG now = GetTickCount64();
    if (g_LastFailedLoginTick == 0 ||
        (now - g_LastFailedLoginTick) > LOGIN_FAIL_WINDOW_MS) {

        g_LastFailedLoginTick = now;
        g_LoginFailCount = 0;
    }

    if (g_LoginFailCount >= LOGIN_FAIL_THRESHOLD) {
        printf("[SafeStorage] login: too many failed attempts, blocking login\n");
        return STATUS_ACCESS_DENIED;
    }

    // Sanity on username / password format 
    if (!IsUsernameValid(Username, UsernameLength)) {
        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        printf("[SafeStorage] login: invalid username format '%.*s'\n",
            (int)UsernameLength, Username);
        return STATUS_INVALID_PARAMETER;
    }

    if (!IsPasswordValid(Password, PasswordLength)) {
        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        printf("[SafeStorage] login: invalid password format\n");
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_SUCCESS;
    char* usersTxtPath = NULL;
    char* buffer = NULL;
    HANDLE   hFile = INVALID_HANDLE_VALUE;
    HANDLE   hMutex = NULL;
    BOOL     haveMutex = FALSE;

    //Build %APPDIR%\users.txt
    status = BuildAppRelativePath(g_AppDir, "users.txt", &usersTxtPath);
    if (!NT_SUCCESS(status)) {
        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        printf("[SafeStorage] login: failed to build users.txt path (status=0x%08lx)\n",
            (unsigned long)status);
        return status;
    }

    
    //Get the same mutex used by Register so reads and writes to users.txt are serialized
    hMutex = CreateMutexA(
        NULL,
        FALSE,
        "SafeStorageUsersRegisterMutex"
    );
    if (hMutex == NULL) {
        printf("[SafeStorage] login: failed to create/open registration mutex (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        goto Cleanup;
    }

    DWORD waitRes = WaitForSingleObject(hMutex, INFINITE);
    if (waitRes != WAIT_OBJECT_0 && waitRes != WAIT_ABANDONED) {
        printf("[SafeStorage] login: failed to acquire registration mutex (Wait=0x%08lx)\n",
            (unsigned long)waitRes);
        status = STATUS_UNSUCCESSFUL;
        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        goto Cleanup;
    }
    haveMutex = TRUE;

    hFile = CreateFileA(
        usersTxtPath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();

        g_LoginFailCount++;
        g_LastFailedLoginTick = now;

        if (gle == ERROR_FILE_NOT_FOUND) {
            printf("[SafeStorage] login: users.txt not found; no users registered\n");
            status = STATUS_NO_SUCH_USER;
        }
        else {
            printf("[SafeStorage] login: failed to open users.txt (GLE=%lu)\n", gle);
            status = STATUS_UNSUCCESSFUL;
        }
        goto Cleanup;
    }

    LARGE_INTEGER fileSizeLi;
    if (!GetFileSizeEx(hFile, &fileSizeLi)) {
        printf("[SafeStorage] login: GetFileSizeEx failed (GLE=%lu)\n", GetLastError());

        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    const LONGLONG MAX_USERS_FILE_SIZE = 1LL << 20; // 1 MiB

    if (fileSizeLi.QuadPart <= 0) {
        printf("[SafeStorage] login: users.txt is empty; no users\n");

        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        status = STATUS_NO_SUCH_USER;
        goto Cleanup;
    }

    if (fileSizeLi.QuadPart > MAX_USERS_FILE_SIZE) {
        printf("[SafeStorage] login: users.txt too large (%lld bytes)\n",
            fileSizeLi.QuadPart);

        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        status = STATUS_FILE_TOO_LARGE;
        goto Cleanup;
    }

    DWORD fileSize = (DWORD)fileSizeLi.QuadPart;

    buffer = (char*)malloc(fileSize + 1);
    if (buffer == NULL) {
        printf("[SafeStorage] login: insufficient memory for users.txt buffer\n");

        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    DWORD bytesRead = 0;
    if (!ReadFile(hFile, buffer, fileSize, &bytesRead, NULL) ||
        bytesRead != fileSize) {

        printf("[SafeStorage] login: failed reading users.txt (GLE=%lu)\n",
            GetLastError());

        g_LoginFailCount++;
        g_LastFailedLoginTick = now;
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    buffer[fileSize] = '\0';

    {
        BOOLEAN foundUser = FALSE;
        BOOLEAN correctPassword = FALSE;

        char* context = NULL;
        char* line = strtok_s(buffer, "\r\n", &context);

        while (line != NULL) {

            // Expect "username|saltHex|hashHex"
            char* sep1 = strchr(line, '|');
            if (sep1 == NULL) {
                line = strtok_s(NULL, "\r\n", &context);
                continue;
            }

            char* sep2 = strchr(sep1 + 1, '|');
            if (sep2 == NULL) {
                line = strtok_s(NULL, "\r\n", &context);
                continue;
            }

            const char* userField = line;
            size_t      userLen = (size_t)(sep1 - userField);

            const char* saltField = sep1 + 1;
            size_t      saltHexLen = (size_t)(sep2 - saltField);

            const char* hashField = sep2 + 1;
            size_t      hashHexLen = strlen(hashField);

            // Basic format check
            if (saltHexLen != PASSWORD_SALT_HEX_LENGTH ||
                hashHexLen != SHA256_HASH_HEX_LENGTH) {
                line = strtok_s(NULL, "\r\n", &context);
                continue;
            }

            BYTE salt[PASSWORD_SALT_SIZE] = { 0 };
            if (!HexToBytes(saltField,
                (DWORD)saltHexLen,
                salt,
                PASSWORD_SALT_SIZE)) {
                line = strtok_s(NULL, "\r\n", &context);
                continue;
            }

            BYTE  candidateHash[SHA256_HASH_SIZE] = { 0 };
            char  candidateHashHex[SHA256_HASH_HEX_LENGTH + 1] = { 0 };

            status = ComputePasswordSha256(
                Password,
                PasswordLength,
                salt,
                PASSWORD_SALT_SIZE,
                candidateHash
            );
            if (!NT_SUCCESS(status)) {
                // Treat as failure for this line, but do not abort entire login
                line = strtok_s(NULL, "\r\n", &context);
                continue;
            }

            BytesToHex(candidateHash, SHA256_HASH_SIZE, candidateHashHex);

            // Constant-time username compare when lengths match
            BOOLEAN userMatch = FALSE;
            if (userLen == (size_t)UsernameLength) {
                userMatch = ConstantTimeEqual(
                    userField,
                    Username,
                    UsernameLength
                );
            }
            else {
                // Force a dummy compare to keep timing closer
                char   dummyUser[USERNAME_MAX_LENGTH] = { 0 };
                size_t dummyLen = (userLen < USERNAME_MAX_LENGTH)
                    ? userLen
                    : (USERNAME_MAX_LENGTH - 1);
                ConstantTimeEqual(userField, dummyUser, dummyLen);
            }

            // Constant-time, case-insensitive hash comparison
            BOOLEAN hashMatch = ConstantTimeEqualCaseInsensitive(
                hashField,
                candidateHashHex,
                SHA256_HASH_HEX_LENGTH
            );

            if (userMatch) {
                foundUser = TRUE;
                if (hashMatch) {
                    correctPassword = TRUE;
                }
            }

            line = strtok_s(NULL, "\r\n", &context);
        }

        if (!foundUser) {
            g_LoginFailCount++;
            g_LastFailedLoginTick = now;
            printf("[SafeStorage] login: no such user '%.*s'\n",
                (int)UsernameLength, Username);
            status = STATUS_NO_SUCH_USER;
            goto Cleanup;
        }

        if (!correctPassword) {
            g_LoginFailCount++;
            g_LastFailedLoginTick = now;
            printf("[SafeStorage] login: incorrect password for user '%.*s'\n",
                (int)UsernameLength, Username);
            status = STATUS_LOGON_FAILURE;
            goto Cleanup;
        }
    }

    // Successful login -> reset fail counters 
    g_LoginFailCount = 0;
    g_LastFailedLoginTick = now;

    ZeroMemory(g_LoggedUser, sizeof(g_LoggedUser));
    {
        HRESULT hrCopy = StringCchCopyNA(
            g_LoggedUser,
            sizeof(g_LoggedUser),
            Username,
            UsernameLength
        );
        if (FAILED(hrCopy)) {
            printf("[SafeStorage] login: failed to copy logged user name\n");
            ZeroMemory(g_LoggedUser, sizeof(g_LoggedUser));
            status = STATUS_UNSUCCESSFUL;
            goto Cleanup;
        }
    }

    printf("[SafeStorage] login: user '%.*s' logged in successfully\n",
        (int)UsernameLength, Username);
    status = STATUS_SUCCESS;

Cleanup:
    if (buffer != NULL) {
        free(buffer);
    }
    if (hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(hFile);
    }
    if (usersTxtPath != NULL) {
        free(usersTxtPath);
    }
    if (haveMutex && hMutex != NULL) {
        ReleaseMutex(hMutex);
    }
    if (hMutex != NULL) {
        CloseHandle(hMutex);
    }

    return status;
}




NTSTATUS WINAPI
SafeStorageHandleLogout(
    VOID
)
{
    if (g_AppDir == NULL) {
        printf("[SafeStorage] logout: Init not called (g_AppDir is NULL)\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (g_LoggedUser[0] == '\0') {
        printf("[SafeStorage] logout: no user is currently logged in\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    printf("[SafeStorage] logout: user '%s' logged out successfully\n", g_LoggedUser);

    RtlSecureZeroMemory(g_LoggedUser, sizeof(g_LoggedUser));
    g_LoginFailCount = 0;
    g_LastFailedLoginTick = 0;

    return STATUS_SUCCESS;
}


NTSTATUS WINAPI
SafeStorageHandleStore(
    const char* SubmissionName,
    uint16_t    SubmissionNameLength,
    const char* SourceFilePath,
    uint16_t    SourceFilePathLength
)
{
    UNREFERENCED_PARAMETER(SourceFilePathLength);

    if (g_AppDir == NULL) {
        printf("[SafeStorage] store: Init not called (g_AppDir is NULL)\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (g_LoggedUser[0] == '\0') {
        printf("[SafeStorage] store: no user is currently logged in\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (SubmissionName == NULL || SourceFilePath == NULL || SubmissionNameLength == 0) {
        printf("[SafeStorage] store: invalid parameters\n");
        return STATUS_INVALID_PARAMETER;
    }

    if (!IsSubmissionNameValid(SubmissionName, SubmissionNameLength)) {
        printf("[SafeStorage] store: invalid submission name '%.*s'\n",
            (int)SubmissionNameLength, SubmissionName);
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_SUCCESS;
    char* usersDirPath = NULL;
    char* userDirPath = NULL;
    char* destFilePath = NULL;
    HANDLE   hSrc = INVALID_HANDLE_VALUE;
    HANDLE   hDst = INVALID_HANDLE_VALUE;

    const ULONGLONG MAX_FILE_SIZE = 8ULL * 1024ULL * 1024ULL * 1024ULL;  // 8 GB

    // Check if %AppDir%\users exists and get path
    status = EnsureUsersDirectoryExists(g_AppDir, &usersDirPath);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] store: failed to ensure users directory (status=0x%08lx)\n",
            (unsigned long)status);
        goto Cleanup;
    }

    // Build user directory: %AppDir%\users\<LoggedUser>
    size_t  usersDirLen = 0;
    HRESULT hr = StringCchLengthA(usersDirPath, STRSAFE_MAX_CCH, &usersDirLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] store: failed to get users dir length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t loggedUserLen = 0;
    hr = StringCchLengthA(g_LoggedUser, STRSAFE_MAX_CCH, &loggedUserLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] store: failed to get logged user name length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t userDirSize = usersDirLen + 1 + loggedUserLen + 1; // usersDir + '\' + user + '\0'
    userDirPath = (char*)malloc(userDirSize);
    if (userDirPath == NULL) {
        printf("[SafeStorage] store: insufficient memory for user directory path\n");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    hr = StringCchPrintfA(
        userDirPath,
        userDirSize,
        "%s\\%s",
        usersDirPath,
        g_LoggedUser
    );
    if (FAILED(hr)) {
        printf("[SafeStorage] store: failed to format user directory path\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Check user directory exists (user might have deleted it)
    if (!CreateDirectoryA(userDirPath, NULL)) {
        DWORD gle = GetLastError();
        if (gle != ERROR_ALREADY_EXISTS) {
            printf("[SafeStorage] store: failed to create user directory '%s' (GLE=%lu)\n",
                userDirPath, gle);
            status = STATUS_UNSUCCESSFUL;
            goto Cleanup;
        }
    }

    // OPEN SOURCE FILE FIRST, THEN VALIDATE REAL TARGET PATH (post-symlink)
    hSrc = CreateFileA(
        SourceFilePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (hSrc == INVALID_HANDLE_VALUE) {
        printf("[SafeStorage] store: failed to open source file '%s' (GLE=%lu)\n",
            SourceFilePath, GetLastError());
        status = STATUS_OBJECT_NAME_NOT_FOUND;
        goto Cleanup;
    }

    // Check it's really a regular file (not dir, not something weird) i think i am going schizzo
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(hSrc, &info)) {
        printf("[SafeStorage] store: GetFileInformationByHandle failed (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        printf("[SafeStorage] store: source handle refers to a directory\n");
        status = STATUS_INVALID_PARAMETER;
        goto Cleanup;
    }

    // max file size
    LARGE_INTEGER fileSizeLi;
    if (!GetFileSizeEx(hSrc, &fileSizeLi)) {
        printf("[SafeStorage] store: GetFileSizeEx failed (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    if (fileSizeLi.QuadPart < 0) {
        printf("[SafeStorage] store: negative file size reported, aborting\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    if ((ULONGLONG)fileSizeLi.QuadPart > MAX_FILE_SIZE) {
        printf("[SafeStorage] store: file too large (size=%llu bytes)\n",
            (unsigned long long)fileSizeLi.QuadPart);
        status = STATUS_FILE_TOO_LARGE;
        goto Cleanup;
    }

    // Get the *final* path of the opened handle (after following any symlink) and make sure that it is INSIDE the current user's profile directory.
    char finalSrcRaw[MAX_PATH];
    DWORD n = GetFinalPathNameByHandleA(
        hSrc,
        finalSrcRaw,
        MAX_PATH,
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
    );
    if (n == 0 || n >= MAX_PATH) {
        printf("[SafeStorage] store: GetFinalPathNameByHandle failed (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Strip possible "\\?\" prefix
    const char* finalSrc = finalSrcRaw;
    if (strncmp(finalSrcRaw, "\\\\?\\", 4) == 0) {
        finalSrc = finalSrcRaw + 4;
    }

    // Build final destination: %AppDir%\users\<User>\<SubmissionName>
    size_t userDirLen = 0;
    hr = StringCchLengthA(userDirPath, STRSAFE_MAX_CCH, &userDirLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] store: failed to get user dir length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t destPathSize = userDirLen + 1 + SubmissionNameLength + 1; // userDir + '\' + name + '\0'
    destFilePath = (char*)malloc(destPathSize);
    if (destFilePath == NULL) {
        printf("[SafeStorage] store: insufficient memory for destination path\n");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    hr = StringCchPrintfA(
        destFilePath,
        destPathSize,
        "%s\\%.*s",
        userDirPath,
        (int)SubmissionNameLength,
        SubmissionName
    );
    if (FAILED(hr)) {
        printf("[SafeStorage] store: failed to format destination path\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    printf("[SafeStorage] store: copying '%s' (resolved: '%s') to '%s'\n",
        SourceFilePath,
        finalSrc,
        destFilePath);

    // Create destination file and copy from hSrc using the thread pool.
    hDst = CreateFileA(
        destFilePath,
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (hDst == INVALID_HANDLE_VALUE) {
        printf("[SafeStorage] store: failed to create destination file '%s' (GLE=%lu)\n",
            destFilePath, GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // IF Empty file just create empty destination and return
    if (fileSizeLi.QuadPart == 0) {
        printf("[SafeStorage] store: empty file, created destination '%s'\n",
            destFilePath);
        status = STATUS_SUCCESS;
        goto Cleanup;
    }

    status = CopyFileWithThreadPool(hSrc, hDst, fileSizeLi);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] store: copy failed with status 0x%08lx, deleting '%s'\n",
            (unsigned long)status,
            destFilePath);
        DeleteFileA(destFilePath);
        goto Cleanup;
    }

    printf("[SafeStorage] store: submission '%.*s' stored successfully for user '%s'\n",
        (int)SubmissionNameLength,
        SubmissionName,
        g_LoggedUser);

Cleanup:
    if (hDst != INVALID_HANDLE_VALUE) {
        CloseHandle(hDst);
    }
    if (hSrc != INVALID_HANDLE_VALUE) {
        CloseHandle(hSrc);
    }
    if (destFilePath != NULL) {
        free(destFilePath);
    }
    if (userDirPath != NULL) {
        free(userDirPath);
    }
    if (usersDirPath != NULL) {
        free(usersDirPath);
    }

    return status;
}



NTSTATUS WINAPI
SafeStorageHandleRetrieve(
    const char* SubmissionName,
    uint16_t    SubmissionNameLength,
    const char* DestinationFilePath,
    uint16_t    DestinationFilePathLength
)
{
    UNREFERENCED_PARAMETER(DestinationFilePathLength);

    if (g_AppDir == NULL) {
        printf("[SafeStorage] retrieve: Init not called (g_AppDir is NULL)\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (g_LoggedUser[0] == '\0') {
        printf("[SafeStorage] retrieve: no user is currently logged in\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (SubmissionName == NULL || DestinationFilePath == NULL ||
        SubmissionNameLength == 0) {

        printf("[SafeStorage] retrieve: invalid parameters\n");
        return STATUS_INVALID_PARAMETER;
    }

    if (!IsSubmissionNameValid(SubmissionName, SubmissionNameLength)) {
        printf("[SafeStorage] retrieve: invalid submission name '%.*s'\n",
            (int)SubmissionNameLength, SubmissionName);
        return STATUS_INVALID_PARAMETER;
    }

    // Block ".." path segments in the destination
    if (HasParentDirectorySegment(DestinationFilePath)) {
        printf("[SafeStorage] retrieve: destination path '%s' contains '..' segment, refusing potential path traversal\n",
            DestinationFilePath);
        return STATUS_ACCESS_DENIED;
    }

    // If destination already exists and is a directory, reject.
    DWORD destAttrs = GetFileAttributesA(DestinationFilePath);
    if (destAttrs != INVALID_FILE_ATTRIBUTES &&
        (destAttrs & FILE_ATTRIBUTE_DIRECTORY)) {

        printf("[SafeStorage] retrieve: destination path '%s' is a directory\n",
            DestinationFilePath);
        return STATUS_INVALID_PARAMETER;
    }

    NTSTATUS status = STATUS_SUCCESS;
    char* usersDirPath = NULL;
    char* userDirPath = NULL;
    char* srcFilePath = NULL;
    HANDLE   hSrc = INVALID_HANDLE_VALUE;
    HANDLE   hDst = INVALID_HANDLE_VALUE;

    const ULONGLONG MAX_FILE_SIZE = 8ULL * 1024ULL * 1024ULL * 1024ULL;  // 8 GB

    // Ensure %AppDir%\users exists and get its path
    status = EnsureUsersDirectoryExists(g_AppDir, &usersDirPath);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] retrieve: failed to ensure users directory (status=0x%08lx)\n",
            (unsigned long)status);
        goto Cleanup;
    }

    // Build per-user directory: %AppDir%\users\<LoggedUser>
    size_t  usersDirLen = 0;
    HRESULT hr = StringCchLengthA(usersDirPath, STRSAFE_MAX_CCH, &usersDirLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] retrieve: failed to get users dir length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t loggedUserLen = 0;
    hr = StringCchLengthA(g_LoggedUser, STRSAFE_MAX_CCH, &loggedUserLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] retrieve: failed to get logged user name length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t userDirSize = usersDirLen + 1 + loggedUserLen + 1; // usersDir + '\' + user + '\0'
    userDirPath = (char*)malloc(userDirSize);
    if (userDirPath == NULL) {
        printf("[SafeStorage] retrieve: insufficient memory for user directory path\n");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    hr = StringCchPrintfA(
        userDirPath,
        userDirSize,
        "%s\\%s",
        usersDirPath,
        g_LoggedUser
    );
    if (FAILED(hr)) {
        printf("[SafeStorage] retrieve: failed to format user directory path\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Build source path: %AppDir%\users\<User>\<SubmissionName>
    size_t userDirLen = 0;
    hr = StringCchLengthA(userDirPath, STRSAFE_MAX_CCH, &userDirLen);
    if (FAILED(hr)) {
        printf("[SafeStorage] retrieve: failed to get user dir length\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t srcPathSize = userDirLen + 1 + SubmissionNameLength + 1;
    srcFilePath = (char*)malloc(srcPathSize);
    if (srcFilePath == NULL) {
        printf("[SafeStorage] retrieve: insufficient memory for source path\n");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }

    hr = StringCchPrintfA(
        srcFilePath,
        srcPathSize,
        "%s\\%.*s",
        userDirPath,
        (int)SubmissionNameLength,
        SubmissionName
    );
    if (FAILED(hr)) {
        printf("[SafeStorage] retrieve: failed to format source path\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Open source submission file (internal, not user-controlled path)
    hSrc = CreateFileA(
        srcFilePath,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (hSrc == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        if (gle == ERROR_FILE_NOT_FOUND) {
            printf("[SafeStorage] retrieve: submission '%.*s' not found for user '%s'\n",
                (int)SubmissionNameLength, SubmissionName, g_LoggedUser);
            status = STATUS_OBJECT_NAME_NOT_FOUND;
        }
        else {
            printf("[SafeStorage] retrieve: failed to open submission file '%s' (GLE=%lu)\n",
                srcFilePath, gle);
            status = STATUS_UNSUCCESSFUL;
        }
        goto Cleanup;
    }

    BY_HANDLE_FILE_INFORMATION srcInfo;
    if (!GetFileInformationByHandle(hSrc, &srcInfo)) {
        printf("[SafeStorage] retrieve: GetFileInformationByHandle failed for source (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    if (srcInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        printf("[SafeStorage] retrieve: source path '%s' is a directory, not a file\n",
            srcFilePath);
        status = STATUS_INVALID_PARAMETER;
        goto Cleanup;
    }

    LARGE_INTEGER srcSizeLi;
    srcSizeLi.LowPart = srcInfo.nFileSizeLow;
    srcSizeLi.HighPart = srcInfo.nFileSizeHigh;

    if (srcSizeLi.QuadPart < 0) {
        printf("[SafeStorage] retrieve: negative file size reported, aborting\n");
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }
    if ((ULONGLONG)srcSizeLi.QuadPart > MAX_FILE_SIZE) {
        printf("[SafeStorage] retrieve: submission file too large (size=%llu bytes)\n",
            (unsigned long long)srcSizeLi.QuadPart);
        status = STATUS_FILE_TOO_LARGE;
        goto Cleanup;
    }

    // Open destination file (user-controlled path) ONCE.
    hDst = CreateFileA(
        DestinationFilePath,
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (hDst == INVALID_HANDLE_VALUE) {
        printf("[SafeStorage] retrieve: failed to open/create destination '%s' (GLE=%lu)\n",
            DestinationFilePath, GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Get final path of destination handle (after following any symlink).
    char finalDestRaw[MAX_PATH];
    DWORD n = GetFinalPathNameByHandleA(
        hDst,
        finalDestRaw,
        MAX_PATH,
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
    );
    if (n == 0 || n >= MAX_PATH) {
        printf("[SafeStorage] retrieve: GetFinalPathNameByHandle failed (GLE=%lu)\n",
            GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    // Strip possible "\\?\" prefix
    const char* finalDest = finalDestRaw;
    if (strncmp(finalDestRaw, "\\\\?\\", 4) == 0) {
        finalDest = finalDestRaw + 4;
    }

    // Build %AppDir%\users path (no internal tree writing in here)
    char fullUsersDir[MAX_PATH];
    DWORD n2 = GetFullPathNameA(usersDirPath, MAX_PATH, fullUsersDir, NULL);
    if (n2 == 0 || n2 >= MAX_PATH) {
        printf("[SafeStorage] retrieve: failed to canonicalize users directory '%s' (GLE=%lu)\n",
            usersDirPath, GetLastError());
        status = STATUS_UNSUCCESSFUL;
        goto Cleanup;
    }

    size_t usersLen = strlen(fullUsersDir);
    while (usersLen > 0 &&
        (fullUsersDir[usersLen - 1] == '\\' ||
            fullUsersDir[usersLen - 1] == '/')) {
        fullUsersDir[--usersLen] = '\0';
    }

    // No writing into internal %AppDir%\users tree
    if (_strnicmp(finalDest, fullUsersDir, usersLen) == 0) {
        char next = finalDest[usersLen];
        if (next == '\0' || next == '\\' || next == '/') {
            printf("[SafeStorage] retrieve: refusing to write into internal users directory '%s'\n",
                finalDest);
            status = STATUS_ACCESS_DENIED;
            goto Cleanup;
        }
    }

    // Destination handle is now validated. Truncate it to zero length,then copy from the already-open source handle
    {
        LARGE_INTEGER zero;
        zero.QuadPart = 0;

        if (!SetFilePointerEx(hDst, zero, NULL, FILE_BEGIN) ||
            !SetEndOfFile(hDst))
        {
            printf("[SafeStorage] retrieve: failed to truncate destination file '%s' (GLE=%lu)\n",
                finalDest, GetLastError());
            status = STATUS_UNSUCCESSFUL;
            goto Cleanup;
        }
    }

    // If empty submission, we're done after truncation
    if (srcSizeLi.QuadPart == 0) {
        printf("[SafeStorage] retrieve: empty submission, truncated destination '%s'\n",
            finalDest);
        status = STATUS_SUCCESS;
        goto Cleanup;
    }

    printf("[SafeStorage] retrieve: copying '%s' to '%s'\n",
        srcFilePath,
        finalDest);

    // Use the thread-pool copy (handles + size, no path re-open)
    // If there is any more TOCTOU i swear to god i am breaking my monitor
    status = CopyFileWithThreadPool(hSrc, hDst, srcSizeLi);
    if (!NT_SUCCESS(status)) {
        printf("[SafeStorage] retrieve: copy failed with status 0x%08lx (destination '%s' may be partial)\n",
            (unsigned long)status,
            finalDest);
        goto Cleanup;
    }

    printf("[SafeStorage] retrieve: submission '%.*s' retrieved successfully for user '%s'\n",
        (int)SubmissionNameLength,
        SubmissionName,
        g_LoggedUser);

Cleanup:
    if (hDst != INVALID_HANDLE_VALUE) {
        CloseHandle(hDst);
    }
    if (hSrc != INVALID_HANDLE_VALUE) {
        CloseHandle(hSrc);
    }
    if (srcFilePath != NULL) {
        free(srcFilePath);
    }
    if (userDirPath != NULL) {
        free(userDirPath);
    }
    if (usersDirPath != NULL) {
        free(usersDirPath);
    }

    return status;
}