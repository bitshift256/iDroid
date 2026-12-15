// SPDX-License-Identifier: GPL-3.0-or-later

// net.idroid.resolve6 holds: the kernel asks Android's resolver for the name's AAAA records and
// hands the addresses back as 16-byte strings, the way net.idroid.resolve4 does for A records.
// This runs the sysctl alone, with no configd or mDNSResponder: it is the kernel half of the
// AAAA path (issue #210), which the bridge and the DNS-SD XPC path then answer from.
//
//   resolve6 <name>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

int main(int argc, char** argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: resolve6 <name>\n");
    return 2;
  }
  const char* name = argv[1];
  unsigned char addresses[16 * 4];
  size_t len = sizeof addresses;
  if (sysctlbyname("net.idroid.resolve6", addresses, &len, (void*)name, strlen(name))) {
    perror("net.idroid.resolve6");
    return 1;
  }
  if (len < 16 || len % 16) {
    fprintf(stderr, "resolve6 %s: %zu bytes, not a whole address\n", name, len);
    return 1;
  }
  for (size_t at = 0; at < len; at += 16) {
    char text[INET6_ADDRSTRLEN] = {0};
    if (!inet_ntop(AF_INET6, addresses + at, text, sizeof text)) {
      fprintf(stderr, "resolve6 %s: address %zu does not print\n", name, at / 16);
      return 1;
    }
    printf("AAAA %s\n", text);
  }
  printf("done\n");
  return 0;
}
