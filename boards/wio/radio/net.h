#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int net_listen(int port);                      // listening socket, or -1
// Waits until some socket can be read; sets ready[i] for those. Returns how many.
int net_wait(const int *socks, uint8_t *ready, int n, int timeout_ms);
int net_accept(int listener, uint8_t ip[4]);   // client socket, or -1
int net_recv(int sock, uint8_t *buf, int size);  // >0 bytes, 0 closed, <0 nothing yet
int net_send(int sock, const uint8_t *buf, int size);
void net_close(int sock);
long net_ntp(const uint8_t server[4]);         // seconds since 1970, or 0
int net_connect(const uint8_t ip[4], int port);  // outgoing TCP socket, or -1

#ifdef __cplusplus
}
#endif
