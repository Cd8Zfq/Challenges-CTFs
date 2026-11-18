#ifndef KART_H
#define KART_H

/*
 * The vulnerable read lives in src/vuln.S so that its stack frame is part
 * of the challenge specification instead of being chosen by the compiler:
 *
 *   [ buf 0x20 ][ canary ][ saved rbp ][ return address ]
 *        ^+0x00      ^+0x20        ^+0x28          ^+0x30
 */
void vulnerable_read(void);

/* A bare `ret`, used to keep the stack 16-byte aligned before win(). */
extern void kart_ret(void);

/* Reads the flag and writes it to stdout. Exported for the ret2win target. */
void win(void);

#endif /* KART_H */
