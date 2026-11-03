#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * safe32 - challenge pwn 32 bits inspire de la box "Safe" (HackTheBox).
 *
 * Primitive : buffer overflow sur la pile -> ret2system (system dans la PLT).
 *
 * Difference pedagogique avec Safe (x64) :
 *   - En x64, le 1er argument passe par le registre RDI
 *     -> il fallait un gadget "pop rdi ; ret".
 *   - En x86 (cdecl), les arguments passent PAR LA PILE
 *     -> pas de gadget de registre, on empile l'argument apres
 *        l'adresse de retour.
 *
 * Layout d'appel vise sur la pile :
 *   [ system ][ adresse de retour ][ &"/bin/sh" ]
 *
 * Compilation voulue (voir Makefile) :
 *   NX active, pas de canary, pas de PIE.
 */

/* Reference jamais appelee : force /bin/sh ET system a etre presents
   dans le binaire, pour eviter toute fuite libc. */
char *binsh = "/bin/sh";

void never_called(void) {
    system("/bin/sh");
}

void vuln(void) {
    char buf[64];
    puts("Laisse-moi un message :");
    fflush(stdout);
    gets(buf);                 /* lecture non bornee : le debordement est ici */
    printf("Message recu : %s\n", buf);
    fflush(stdout);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    puts("=== safe32 ===");
    puts("Service de messagerie minimaliste.");
    vuln();
    puts("Au revoir.");
    return 0;
}
