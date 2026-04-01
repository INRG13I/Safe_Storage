#pragma once
#include "includes.h"
#include "Commands.h"

#define PASSWORD_SALT_SIZE       16u
#define PASSWORD_SALT_HEX_LENGTH (PASSWORD_SALT_SIZE * 2u)
#define SAFESTORAGE_COPY_THREAD_COUNT   4
#define SAFESTORAGE_COPY_CHUNK_SIZE     (64u * 1024u)                         
#define SAFESTORAGE_COPY_MAX_FILE_SIZE  (8ULL * 1024ULL * 1024ULL * 1024ULL)

typedef struct _FILE_COPY_SHARED
{
    LARGE_INTEGER FileSize;
    DWORD         ChunkSize;
    volatile LONG ErrorFlag;
    NTSTATUS      Status;
} FILE_COPY_SHARED;

typedef struct _FILE_COPY_THREAD_CTX
{
    HANDLE            hSrc;
    HANDLE            hDst;
    DWORD             ThreadIndex;
    DWORD             ThreadCount;
    FILE_COPY_SHARED* Shared;
} FILE_COPY_THREAD_CTX;

BOOLEAN IsUsernameValid(const char* username, uint16_t length);
BOOLEAN IsPasswordValid(const char* password, uint16_t length);
NTSTATUS ComputePasswordSha256(const char* password,uint16_t passwordLength,const BYTE* salt,ULONG saltLength,BYTE outHash[SHA256_HASH_SIZE]);
void BytesToHex(const BYTE* hash, DWORD hashLen, char* outHex);
BOOLEAN HexToBytes(const char* hex, DWORD hexLen, BYTE* outBuf, DWORD outBufLen);
NTSTATUS CheckUserExistsInFile(const char* usersFilePath, const char* username, uint16_t usernameLength, BOOLEAN* outExists);
NTSTATUS BuildAppRelativePath(const char* appDir,const char* leafName,char** outPath);
NTSTATUS EnsureUsersDirectoryExists(const char* appDir,char** outUsersDirPath);
BOOLEAN IsSubmissionNameValid(const char* name, uint16_t length);
NTSTATUS CopyFileWithThreadPool(HANDLE hSrcBase, HANDLE hDstBase,LARGE_INTEGER fileSize);
BOOLEAN HasParentDirectorySegment(const char* path);
BOOLEAN ConstantTimeEqual(const char* a, const char* b, size_t len);
BOOLEAN ConstantTimeEqualCaseInsensitive(const char* a,const char* b,size_t len);
unsigned char ToLowerAscii(unsigned char c);
NTSTATUS GeneratePasswordSalt(BYTE outSalt[PASSWORD_SALT_SIZE]);
BOOLEAN CreateSecureAttributes(SECURITY_ATTRIBUTES* sa, PSECURITY_DESCRIPTOR* pSd);
void FreeSecureAttributes(PSECURITY_DESCRIPTOR sd);
