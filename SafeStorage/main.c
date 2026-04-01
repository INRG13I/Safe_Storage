#include "includes.h"
#include "Commands.h"

/*
 * @brief       Secured main command-line parser for SafeStorage.
 * Fixed: Stack overflows, cleartext logging, uninitialized data usage,
 * fragile command comparisons, and ignored API return values.
 */

static void
PrintHelp()
{
    printf("Available commands:\r\n");
    printf("\t> register <username> <password>\r\n");
    printf("\t> login <username> <password>\r\n");
    printf("\t> logout\r\n");
    printf("\t> store <source file path> <submission name>\r\n");
    printf("\t> retrieve <submission name> <destination file path>\r\n");
    printf("\t> exit\r\n");
}

// Helper to flush standard input on bad reads
static void FlushInputBuffer() 
{
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

int CDECL
main()
{
    char command[10];
    char arg1[MAX_PATH];
    char arg2[MAX_PATH];

    NTSTATUS status = SafeStorageInit();
    if (!NT_SUCCESS(status))
    {
        printf("SafeStorageInit failed with status 0x%08X \r\n", status);
        return -1;
    }

    PrintHelp();
    do
    {
        printf("\r\nEnter your command: \r\n");
        
        // VULN 1 & 3 FIX: Use bounded read and check the return value
        if (scanf_s("%9s", command, (unsigned)_countof(command)) != 1) 
        {
            FlushInputBuffer();
            continue;
        }

        // VULN 4 FIX: Use _strnicmp instead of memcmp for safe, null-aware string matching
        if (_strnicmp(command, "register", 10) == 0)
        {
            if (scanf_s("%259s", arg1, (unsigned)_countof(arg1)) != 1 ||
                scanf_s("%259s", arg2, (unsigned)_countof(arg2)) != 1) 
            {
                printf("Invalid arguments. Usage: register <username> <password>\r\n");
                FlushInputBuffer();
                continue;
            }

            // VULN 2 FIX: Never print the password to the console
            printf("Attempting to register user [%s]...\r\n", arg1);
            
            // VULN 5 FIX: Capture and react to the API return status
            status = SafeStorageHandleRegister(arg1, (uint16_t)strlen(arg1), arg2, (uint16_t)strlen(arg2));
            if (NT_SUCCESS(status)) {
                printf("[SUCCESS] User registered.\r\n");
            } else {
                printf("[ERROR] Registration failed (Status: 0x%08X).\r\n", status);
            }
        }
        else if (_strnicmp(command, "login", 10) == 0)
        {
            if (scanf_s("%259s", arg1, (unsigned)_countof(arg1)) != 1 ||
                scanf_s("%259s", arg2, (unsigned)_countof(arg2)) != 1) 
            {
                printf("Invalid arguments. Usage: login <username> <password>\r\n");
                FlushInputBuffer();
                continue;
            }

            printf("Attempting to log in user [%s]...\r\n", arg1);
            
            status = SafeStorageHandleLogin(arg1, (uint16_t)strlen(arg1), arg2, (uint16_t)strlen(arg2));
            if (NT_SUCCESS(status)) {
                printf("[SUCCESS] Logged in.\r\n");
            } else {
                printf("[ERROR] Login failed (Status: 0x%08X).\r\n", status);
            }
        }
        else if (_strnicmp(command, "logout", 10) == 0)
        {
            printf("Attempting to log out...\r\n");
            status = SafeStorageHandleLogout();
            
            if (NT_SUCCESS(status)) {
                printf("[SUCCESS] Logged out.\r\n");
            } else {
                printf("[ERROR] Logout failed (Status: 0x%08X).\r\n", status);
            }
        }
        else if (_strnicmp(command, "store", 10) == 0)
        {
            if (scanf_s("%259s", arg1, (unsigned)_countof(arg1)) != 1 ||
                scanf_s("%259s", arg2, (unsigned)_countof(arg2)) != 1) 
            {
                printf("Invalid arguments. Usage: store <source file path> <submission name>\r\n");
                FlushInputBuffer();
                continue;
            }

            printf("Attempting to store file as submission [%s]...\r\n", arg2);
            status = SafeStorageHandleStore(arg2, (uint16_t)strlen(arg2), arg1, (uint16_t)strlen(arg1));
            
            if (NT_SUCCESS(status)) {
                printf("[SUCCESS] File stored successfully.\r\n");
            } else {
                printf("[ERROR] Store operation failed (Status: 0x%08X).\r\n", status);
            }
        }
        else if (_strnicmp(command, "retrieve", 10) == 0)
        {
            if (scanf_s("%259s", arg1, (unsigned)_countof(arg1)) != 1 ||
                scanf_s("%259s", arg2, (unsigned)_countof(arg2)) != 1) 
            {
                printf("Invalid arguments. Usage: retrieve <submission name> <destination file path>\r\n");
                FlushInputBuffer();
                continue;
            }

            printf("Attempting to retrieve submission [%s]...\r\n", arg1);
            status = SafeStorageHandleRetrieve(arg1, (uint16_t)strlen(arg1), arg2, (uint16_t)strlen(arg2));
            
            if (NT_SUCCESS(status)) {
                printf("[SUCCESS] File retrieved successfully.\r\n");
            } else {
                printf("[ERROR] Retrieve operation failed (Status: 0x%08X).\r\n", status);
            }
        }
        else if (_strnicmp(command, "exit", 10) == 0)
        {
            printf("Shutting down SafeStorage. Bye!\r\n");
            break;
        }
        else
        {
            printf("Unknown command. Try again!\r\n");
            FlushInputBuffer();
        }
        
    } while (TRUE);

    SafeStorageDeinit();
    return 0;
}
