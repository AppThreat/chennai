#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void render(char *out, size_t size, const char *host);

static void ping(const char *host)
{
    char command[256];
    snprintf(command, sizeof command, "ping -c 1 %s", host);
    system(command); // scan: command-injection
}

static void look_up(const char *host)
{
    char lookup[256] = "nslookup ";
    strncat(lookup, host, sizeof lookup - strlen(lookup) - 1);
    FILE *out = popen(lookup, "r"); // scan: command-injection
    if (out != NULL)
        pclose(out);
}

static void trace(const char *host)
{
    char traced[256];
    render(traced, sizeof traced, host);
    system(traced); // scan: command-injection
}

static void ping_often(const char *text)
{
    char often[64];
    long count = strtol(text, NULL, 10);
    snprintf(often, sizeof often, "ping -c %ld localhost", count);
    system(often);
}

static void ping_times(const char *text)
{
    char times[64];
    snprintf(times, sizeof times, "ping -c %d localhost", atoi(text));
    system(times);
}

static void ping_sized(const char *text)
{
    char sized[64];
    snprintf(sized, sizeof sized, "ping -s %ld localhost", strtol(text, NULL, 10));
    system(sized);
}

static void run_listed(const char *name)
{
    if (strcmp(name, "ls") != 0 && strcmp(name, "ps") != 0)
        return;
    system(name);
}

static void run_unlisted(const char *unlisted)
{
    if (strcmp(unlisted, "rm") == 0)
        return;
    system(unlisted); // scan: command-injection
}

static void run_shell(const char *line)
{
    execl("/bin/sh", "sh", "-c", line, (char *)NULL); // scan: command-injection
}

static void run_ping(const char *host)
{
    execlp("ping", "ping", "-c", "1", host, (char *)NULL);
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 1;
    system(argv[1]); // scan: command-injection
    ping(argv[1]);
    look_up(argv[1]);
    trace(argv[1]);
    ping_often(argv[1]);
    ping_times(argv[1]);
    ping_sized(argv[1]);
    run_listed(argv[1]);
    run_unlisted(argv[1]);
    run_ping(argv[1]);
    run_shell(argv[1]);
    system("uptime");
    return 0;
}
