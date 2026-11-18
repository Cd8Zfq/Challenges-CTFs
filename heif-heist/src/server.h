#ifndef SERVER_H
#define SERVER_H

/* Request framing (little endian):
 *
 *   client -> server : u32 length | length bytes of MHIF
 *   server -> client : u32 status | u32 length | payload
 *
 * status 0 = success (payload is a PAM image)
 * status 1 = framing error
 * status 2 = parse/decode error (payload is a text message)
 */
#define SERVER_MAX_REQUESTS 512

int serve_loop(void);

#endif /* SERVER_H */
