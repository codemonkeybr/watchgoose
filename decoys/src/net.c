// Thin wrapper over lwIP sockets. Kept in C because lwIP's headers do not build as
// C++ here, and the Arduino WiFiServer blocks in accept(), so it can serve one port.
#if __has_include(<platform_opts.h>)
#include <platform_opts.h>  // Realtek AmebaD: must come before lwIP
#endif
#include <lwip/sockets.h>
#include <string.h>

#include "net.h"

// Socket timeouts: an int of milliseconds in Realtek's lwIP, a struct timeval in the
// ESP32's (standard). The value of this lwIP option says which.
static void set_timeout(int s, int option, int ms) {
#if LWIP_SO_SNDRCVTIMEO_NONSTANDARD
  lwip_setsockopt(s, SOL_SOCKET, option, &ms, sizeof(ms));
#else
  struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
  lwip_setsockopt(s, SOL_SOCKET, option, &tv, sizeof(tv));
#endif
}

int net_listen(int port) {
  const int s = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s < 0) return -1;
  int reuse = 1;  // reopen a port that still has connections in TIME_WAIT
  lwip_setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = INADDR_ANY;
  if (lwip_bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0 || lwip_listen(s, 2) < 0) {
    lwip_close(s);
    return -1;
  }
  return s;
}

int net_wait(const int *socks, uint8_t *ready, int n, int timeout_ms) {
  fd_set set;
  FD_ZERO(&set);
  int top = -1;
  for (int i = 0; i < n; i++) {
    ready[i] = 0;
    if (socks[i] < 0) continue;
    FD_SET(socks[i], &set);
    if (socks[i] > top) top = socks[i];
  }
  if (top < 0) return 0;
  struct timeval wait = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
  const int count = lwip_select(top + 1, &set, NULL, NULL, &wait);
  if (count <= 0) return 0;
  for (int i = 0; i < n; i++)
    if (socks[i] >= 0 && FD_ISSET(socks[i], &set)) ready[i] = 1;
  return count;
}

int net_accept(int listener, uint8_t ip[4]) {
  struct sockaddr_in peer;
  socklen_t len = sizeof(peer);
  const int c = lwip_accept(listener, (struct sockaddr *)&peer, &len);
  if (c >= 0) {
    memcpy(ip, &peer.sin_addr.s_addr, 4);
    set_timeout(c, SO_RCVTIMEO, 50);  // select() says when data is there; never wait long in recv
    set_timeout(c, SO_SNDTIMEO, 2000);
  }
  return c;
}

int net_recv(int sock, uint8_t *buf, int size) {
  return lwip_recv(sock, buf, size, 0);
}

int net_send(int sock, const uint8_t *buf, int size) {
  return lwip_send(sock, buf, size, 0);
}

void net_close(int sock) {
  lwip_close(sock);
}

// One SNTP request. Returns seconds since 1970, or 0.
long net_ntp(const uint8_t server[4]) {
  const int s = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s < 0) return 0;
  set_timeout(s, SO_RCVTIMEO, 2000);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(123);
  memcpy(&addr.sin_addr.s_addr, server, 4);
  uint8_t packet[48];
  memset(packet, 0, sizeof(packet));
  packet[0] = 0x1B;  // version 3, client mode
  long epoch = 0;
  if (lwip_sendto(s, packet, sizeof(packet), 0, (struct sockaddr *)&addr, sizeof(addr)) == 48 &&
      lwip_recv(s, packet, sizeof(packet), 0) == 48) {
    const uint32_t ntp = ((uint32_t)packet[40] << 24) | ((uint32_t)packet[41] << 16) |
                         ((uint32_t)packet[42] << 8) | packet[43];
    if (ntp) epoch = (long)(ntp - 2208988800UL);  // NTP counts from 1900
  }
  lwip_close(s);
  return epoch;
}

int net_connect(const uint8_t ip[4], int port) {
  const int s = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s < 0) return -1;
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  memcpy(&addr.sin_addr.s_addr, ip, 4);
  set_timeout(s, SO_SNDTIMEO, 5000);  // connect and send
  if (lwip_connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    lwip_close(s);
    return -1;
  }
  set_timeout(s, SO_RCVTIMEO, 50);  // reads poll: never stall the decoys
  return s;
}
