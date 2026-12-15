// SPDX-License-Identifier: GPL-3.0-or-later

// Run as a launchd job on a booted system with idroid-dns, configd and
// mDNSResponder. No HTTP connection is made. See docs/architecture.md.
//
// Checks the bridge separately from the system resolver. An A or AAAA question must receive
// a NOERROR answer whose records are of the asked type with a 4- or 16-byte address; a name
// with no record of that type gets an empty answer, not an error; and a label that cannot be
// forwarded verbatim must receive FORMERR. AAAA is answered from the kernel's AF_INET6
// lookup (net.idroid.resolve6), which is what issue #210 lacked.
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// The name as DNS labels, root label included.
static size_t encode(uint8_t* out, const char* name) {
  size_t len = 0;
  while (*name) {
    const char* dot = strchr(name, '.');
    size_t label = dot ? (size_t)(dot - name) : strlen(name);
    if (!label) break;  // a trailing dot
    out[len++] = (uint8_t)label;
    memcpy(out + len, name, label);
    len += label;
    if (!dot) break;
    name = dot + 1;
  }
  out[len++] = 0;
  return len;
}

// One question to the bridge, and the reply checked: the query's id, a response with one
// question and the expected rcode, then every answer a record named by the question's
// pointer, class IN, of the asked type and address length. The answer count, or -1 when
// the reply is malformed or for another question.
static int exchange(int fd, const char* name, uint16_t qtype, int rcode) {
  if (strlen(name) > 250) return -1;  // the request buffer's room after its question fields
  uint8_t request[300] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
  size_t qlen = 12 + encode(request + 12, name);
  request[qlen++] = (uint8_t)(qtype >> 8);
  request[qlen++] = (uint8_t)qtype;
  request[qlen++] = 0;
  request[qlen++] = 1;
  struct sockaddr_in server = {.sin_len = sizeof server, .sin_family = AF_INET, .sin_port = htons(53),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (sendto(fd, request, qlen, 0, (struct sockaddr*)&server, sizeof server) != (ssize_t)qlen) return -1;
  struct pollfd ready = {.fd = fd, .events = POLLIN};
  if (poll(&ready, 1, 3000) != 1) return -1;
  uint8_t response[512];
  ssize_t n = recv(fd, response, sizeof response, 0);
  if (n < 12 || memcmp(request, response, 2) || !(response[2] & 0x80) ||
      (response[3] & 15) != rcode || response[5] != (rcode ? 0 : 1))
    return -1;
  if (rcode) return n == 12 ? 0 : -1;
  unsigned answers = (unsigned)(response[6] << 8 | response[7]);
  size_t off = qlen;
  for (unsigned i = 0; i < answers; ++i) {
    if (off + 12 > (size_t)n || response[off] != 0xc0 || response[off + 1] != 12) return -1;
    uint16_t type = (uint16_t)(response[off + 2] << 8 | response[off + 3]);
    uint16_t cls = (uint16_t)(response[off + 4] << 8 | response[off + 5]);
    uint16_t rdlen = (uint16_t)(response[off + 10] << 8 | response[off + 11]);
    if (type != qtype || cls != 1 || (qtype == 1 ? rdlen != 4 : rdlen != 16)) return -1;
    off += 12 + rdlen;
  }
  return off == (size_t)n ? (int)answers : -1;
}

// The name a<b>b, whose middle label holds a byte the bridge cannot pass to Android's
// resolver: the reply must be FORMERR with no question.
static int malformed(int fd, uint8_t middle) {
  uint8_t request[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                       3, 'a', middle, 'b', 0, 0, 1, 0, 1};
  struct sockaddr_in server = {.sin_len = sizeof server, .sin_family = AF_INET, .sin_port = htons(53),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (sendto(fd, request, sizeof request, 0, (struct sockaddr*)&server, sizeof server) != sizeof request)
    return 0;
  struct pollfd ready = {.fd = fd, .events = POLLIN};
  if (poll(&ready, 1, 3000) != 1) return 0;
  uint8_t response[512];
  ssize_t n = recv(fd, response, sizeof response, 0);
  return n == 12 && !memcmp(request, response, 2) && (response[2] & 0x80) &&
         (response[3] & 15) == 1 && response[5] == 0;
}

int main(int argc, char** argv) {
  const char* name = argc > 1 ? argv[1] : "example.com";
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 2) sleep((unsigned)atoi(argv[2]));  // allow configd to start after boot
  // Start with libc before any direct query can start the DNS daemon.
  struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *list = NULL;
  int err = getaddrinfo(name, NULL, &hints, &list);
  // A name may have AAAA records and none of A (ipv6.google.com): that is not a failure here,
  // and the AAAA check below is the one that answers issue #210.
  int okA = !err && list;
  if (!okA) printf("getaddrinfo(%s, AF_INET): %s\n", name, gai_strerror(err));
  char ip[INET6_ADDRSTRLEN];
  struct sockaddr_in* addr = (struct sockaddr_in*)list->ai_addr;
  int ok = list->ai_family == AF_INET && addr && addr->sin_addr.s_addr &&
           inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof ip);
  if (ok) printf("getaddrinfo(%s, AF_INET): %s\n", name, ip);
  // libc's AAAA as well. Reported, not required: the network may give none, but a name the
  // bridge has an AAAA for must not fail here (that was the issue #210 symptom).
  list = NULL;
  hints.ai_family = AF_INET6;
  err = getaddrinfo(name, NULL, &hints, &list);
  if (!err && list && list->ai_family == AF_INET6 &&
      inet_ntop(AF_INET6, &((struct sockaddr_in6*)list->ai_addr)->sin6_addr, ip, sizeof ip))
    printf("getaddrinfo(%s, AF_INET6): %s\n", name, ip);
  else
    printf("getaddrinfo(%s, AF_INET6): %s\n", name, err ? gai_strerror(err) : "no address");
  if (list) {
    freeaddrinfo(list);
    list = NULL;
  }
  if (!okA) return 1;

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  int a = fd >= 0 ? exchange(fd, name, 1, 0) : -1;
  int aaaa = fd >= 0 ? exchange(fd, name, 28, 0) : -1;
  printf("bridge: %s A %d, AAAA %d\n", name, a, aaaa);
  ok = ok && a >= 0 && aaaa >= 0;
  // A name with no A or AAAA is an empty NOERROR answer, not an error.
  ok = ok && exchange(fd, "a.z.b", 1, 0) == 0 && exchange(fd, "a.z.b", 28, 0) == 0;
  ok = ok && malformed(fd, '.') && malformed(fd, 0) && malformed(fd, '"') && malformed(fd, '\\') &&
       malformed(fd, ' ');
  if (fd >= 0) close(fd);
  puts(ok ? "done" : "FAILED");
  return !ok;
}
