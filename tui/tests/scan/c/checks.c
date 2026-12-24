#include <limits.h>
#include <stdlib.h>
#include <string.h>

void *pool_malloc(size_t size);

char *keep(const char *text, size_t len)
{
    char *copy = pool_malloc(len + 1);
    if (copy == NULL)
        return NULL;
    memcpy(copy, text, len);
    copy[len] = '\0';
    return copy;
}

char *keep_short(const char *text, size_t len, size_t room)
{
    char *copy = pool_malloc(room + 1);
    if (copy == NULL)
        return NULL;
    memcpy(copy, text, len); // scan: MS-BOUND-002
    return copy;
}

char *joined(size_t head, size_t len)
{
    char *p;
    if (head + len + 1 <= len)
        return NULL;
    p = malloc(head + len + 1);
    return p;
}

char *joined_late(size_t head, size_t len)
{
    char *p = malloc(head + len + 1); // scan: MS-INT-001
    if (head + len + 1 <= len)
        return NULL; // scan: MS-ALLOC-003
    return p;
}

int cut(const char *s, ssize_t end)
{
    size_t len = strlen(s);
    if (len > SSIZE_MAX)
        return -1;
    if (end >= (ssize_t)len)
        end = len - 1;
    return s[end];
}

int cut_unbounded(const char *s, ssize_t end)
{
    size_t len = strlen(s);
    if (end >= (ssize_t)len) // scan: MS-INT-002
        end = len - 1;
    return s[end];
}
