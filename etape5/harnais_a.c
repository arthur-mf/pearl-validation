/*
 * Harnais de la campagne A (étape 5) : appelle l'interface C officielle du vérificateur
 * (libzk_pow_ffi.a, en-tête zk_pow_ffi.h généré par cbindgen) sur des certificats mutés.
 *
 * Différences avec etape3/harnais.c :
 *   - les données publiques et les preuves sont décrites par une spec « base=<fichier> » suivie
 *     d'opérations de mutation (xor, set, tronque, ajoute), appliquées en mémoire : aucun fichier
 *     par mutation n'est matérialisé ;
 *   - sous Unix, chaque cas s'exécute dans un processus fils (fork) : un crash ou un abort du
 *     vérificateur est enregistré comme tel et la campagne continue avec le cas suivant.
 *     Sous Windows (pas de fork), les cas s'enchaînent dans le processus principal et un crash
 *     interrompt la campagne : la détection de crash est propre à Linux.
 *
 * Usage : harnais_a <cas.tsv> <observe.tsv>
 * Les chemins des fichiers de base sont relatifs au répertoire courant.
 *
 * Colonnes de cas.tsv (séparées par des tabulations) :
 *   id  fonction  en-tête  spec_publique  spec_preuve  arg1  arg2
 *   fonction : zk1, zk2, zk3, zk2n, zk3n (arg1 = nbits_override), plain (arg1 = cert_version,
 *              arg2 = nbits_override), rang (arg1 = nbits)
 *   en-tête  : « nul » ou version:prev_hex:merkle_hex:timestamp:nbits
 *   spec     : « - » (absent) ou « base=<fichier> » puis des opérations séparées par « ; » :
 *                xor:<offset>:<hh>   octet[offset] ^= 0xhh
 *                set:<offset>:<hh>   octet[offset] = 0xhh
 *                tronque:<n>         longueur tronquée à n octets
 *                ajoute:<hex>        concatène les octets hex à la fin
 *                repete:<hh>:<n>     concatène n octets de valeur 0xhh
 *
 * Sortie : id, code de retour (ou CRASH <signal>, ou ERREUR pour une erreur du harnais),
 * durée en millisecondes, message d'erreur écrit par la bibliothèque.
 * Le harnais ne juge rien : la comparaison aux attendus est faite par verdict.py.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#endif

#include "zk_pow_ffi.h"

/* Dans le fils, les erreurs sont transmises au parent avant de sortir. */
static int fd_resultat = -1;

struct resultat {
    int32_t code;    /* code FFI ; -1 = erreur interne du harnais */
    int32_t signal;  /* signal ayant tué le fils, 0 sinon (rempli par le parent) */
    double duree_ms;
    char message[ERROR_MSG_MAX_SIZE];
};

static void transmettre(struct resultat *r) {
#ifndef _WIN32
    if (fd_resultat >= 0) {
        ssize_t ecrit = write(fd_resultat, r, sizeof *r);
        (void)ecrit;
    }
#else
    (void)r;  /* sans fork, fd_resultat vaut toujours -1 : rien à transmettre */
#endif
}

static void echec(const char *quoi, const char *detail) {
    struct resultat r;
    memset(&r, 0, sizeof r);
    r.code = -1;
    snprintf(r.message, sizeof r.message, "erreur harnais : %s : %s", quoi, detail);
    transmettre(&r);
    fprintf(stderr, "harnais_a : %s : %s\n", quoi, detail);
    if (fd_resultat >= 0) _Exit(3);  /* C11 : pas de flush des buffers stdio hérités du parent */
    exit(3);
}

/* Lit un fichier entier. */
static unsigned char *lire(const char *chemin, size_t *len) {
    FILE *f = fopen(chemin, "rb");
    if (!f) echec("fichier introuvable", chemin);
    if (fseek(f, 0, SEEK_END) != 0) echec("lecture", chemin);
    long n = ftell(f);
    if (n < 0) echec("lecture", chemin);
    rewind(f);
    unsigned char *p = malloc((size_t)n + 1);
    if (!p) echec("mémoire", chemin);
    if (fread(p, 1, (size_t)n, f) != (size_t)n) echec("lecture", chemin);
    fclose(f);
    *len = (size_t)n;
    return p;
}

/* Découpe *reste au prochain séparateur (équivalent portable de strsep). */
static char *jeton(char **reste, char separateur) {
    char *debut = *reste;
    if (!debut) return NULL;
    char *fin = strchr(debut, separateur);
    if (fin) {
        *fin = '\0';
        *reste = fin + 1;
    } else {
        *reste = NULL;
    }
    return debut;
}

static void hex(const char *texte, uint8_t *sortie, size_t n) {
    if (strlen(texte) != 2 * n) echec("hachage hexadécimal de longueur invalide", texte);
    for (size_t i = 0; i < n; i++) {
        unsigned int octet;
        if (sscanf(texte + 2 * i, "%2x", &octet) != 1) echec("hexadécimal invalide", texte);
        sortie[i] = (uint8_t)octet;
    }
}

static unsigned long nombre(const char *texte, const char *quoi) {
    char *fin = NULL;
    unsigned long v = strtoul(texte, &fin, 0);
    if (!fin || *fin != '\0') echec(quoi, texte);
    return v;
}

/* Octet écrit en hexadécimal sans préfixe (format « 02x » du générateur). */
static unsigned long octet_hex(const char *texte) {
    char *fin = NULL;
    unsigned long v = strtoul(texte, &fin, 16);
    if (!fin || *fin != '\0' || v > 0xFF) echec("valeur d'octet invalide", texte);
    return v;
}

/* "nul" → NULL ; sinon version:prev:merkle:timestamp:nbits. */
static IncompleteBlockHeader *entete(char *texte, IncompleteBlockHeader *h) {
    if (strcmp(texte, "nul") == 0) return NULL;
    char *champs[5];
    char *reste = texte;
    for (int i = 0; i < 5; i++) {
        champs[i] = jeton(&reste, ':');
        if (!champs[i]) echec("en-tête incomplet", texte);
    }
    memset(h, 0, sizeof *h);
    h->version = (uint32_t)nombre(champs[0], "version");
    hex(champs[1], h->prev_block, sizeof h->prev_block);
    hex(champs[2], h->merkle_root, sizeof h->merkle_root);
    h->timestamp = (uint32_t)nombre(champs[3], "timestamp");
    h->nbits = (uint32_t)nombre(champs[4], "nbits");
    return h;
}

/* Charge la base puis applique les opérations de mutation, en mémoire. */
static unsigned char *charger_spec(char *spec, size_t *len) {
    if (strcmp(spec, "-") == 0) {
        *len = 0;
        return NULL;
    }
    char *reste = spec;
    char *premier = jeton(&reste, ';');
    if (strncmp(premier, "base=", 5) != 0) echec("spec invalide (base= attendu)", spec);
    unsigned char *data = lire(premier + 5, len);
    char *op;
    while ((op = jeton(&reste, ';')) != NULL) {
        char *args = op;
        char *nom = jeton(&args, ':');
        if (strcmp(nom, "xor") == 0 || strcmp(nom, "set") == 0) {
            char *s_off = jeton(&args, ':');
            char *s_val = jeton(&args, ':');
            if (!s_off || !s_val || jeton(&args, ':') != NULL) echec("opération incomplète", op);
            size_t off = (size_t)nombre(s_off, "offset");
            unsigned long val = octet_hex(s_val);
            if (off >= *len) echec("offset hors limites", op);
            if (nom[0] == 'x') data[off] ^= (unsigned char)val;
            else data[off] = (unsigned char)val;
        } else if (strcmp(nom, "tronque") == 0) {
            char *s_n = jeton(&args, ':');
            if (!s_n || jeton(&args, ':') != NULL) echec("troncature incomplète", op);
            size_t n = (size_t)nombre(s_n, "longueur");
            if (n > *len) echec("troncature plus longue que la base", op);
            *len = n;
        } else if (strcmp(nom, "repete") == 0) {
            char *s_val = jeton(&args, ':');
            char *s_n = jeton(&args, ':');
            if (!s_val || !s_n || jeton(&args, ':') != NULL) echec("répétition incomplète", op);
            unsigned long val = octet_hex(s_val);
            size_t n = (size_t)nombre(s_n, "nombre");
            unsigned char *p = realloc(data, *len + n + 1);
            if (!p) echec("mémoire", op);
            data = p;
            memset(data + *len, (int)val, n);
            *len += n;
        } else if (strcmp(nom, "ajoute") == 0) {
            char *s_hex = jeton(&args, ':');
            if (!s_hex || jeton(&args, ':') != NULL) echec("ajout incomplet", op);
            size_t n_hex = strlen(s_hex);
            if (n_hex % 2 != 0) echec("ajout hexadécimal de longueur impaire", op);
            size_t n_ajout = n_hex / 2;
            unsigned char *p = realloc(data, *len + n_ajout + 1);
            if (!p) echec("mémoire", op);
            data = p;
            for (size_t i = 0; i < n_ajout; i++) {
                unsigned int octet;
                if (sscanf(s_hex + 2 * i, "%2x", &octet) != 1) echec("ajout hexadécimal invalide", op);
                data[*len + i] = (unsigned char)octet;
            }
            *len += n_ajout;
        } else {
            echec("opération inconnue", op);
        }
    }
    return data;
}

static double maintenant_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

/* Exécute un cas et remplit le résultat. Les specs sont modifiées (découpage en jetons). */
static void executer(const char *id, char *fonction, char *texte_entete, char *spec_pub,
                     char *spec_preuve, uint32_t arg1, uint32_t arg2, struct resultat *r) {
    memset(r, 0, sizeof *r);
    IncompleteBlockHeader h_stock;
    IncompleteBlockHeader *h = entete(texte_entete, &h_stock);

    size_t n_pub = 0, n_preuve = 0;
    unsigned char *pub = charger_spec(spec_pub, &n_pub);
    unsigned char *preuve = charger_spec(spec_preuve, &n_preuve);

    CZKProof *zk = calloc(1, sizeof *zk);
    if (!zk) echec("mémoire", id);
    if (pub) {
        if (n_pub > sizeof zk->public_data) echec("données publiques trop longues pour CZKProof", id);
        memcpy(zk->public_data, pub, n_pub);
        zk->public_data_len = n_pub;
    }
    zk->proof_blob = preuve;
    zk->proof_blob_len = n_preuve;

    double debut = maintenant_ms();
    if (strcmp(fonction, "zk1") == 0) {
        r->code = verify_zk_proof_v1(h, zk, r->message);
    } else if (strcmp(fonction, "zk2") == 0) {
        r->code = verify_zk_proof_v2(h, zk, r->message);
    } else if (strcmp(fonction, "zk3") == 0) {
        r->code = verify_zk_proof_v3(h, zk, r->message);
    } else if (strcmp(fonction, "zk2n") == 0) {
        r->code = verify_zk_proof_v2_with_nbits(h, zk, arg1, r->message);
    } else if (strcmp(fonction, "zk3n") == 0) {
        r->code = verify_zk_proof_v3_with_nbits(h, zk, arg1, r->message);
    } else if (strcmp(fonction, "plain") == 0) {
        r->code = verify_plain_proof_ffi(h, preuve, n_preuve, arg1, arg2, r->message);
    } else if (strcmp(fonction, "rang") == 0) {
        r->code = check_rank_penalty(arg1, pub, n_pub, r->message);
    } else {
        echec("fonction inconnue", fonction);
    }
    r->duree_ms = maintenant_ms() - debut;

    free(pub);
    free(preuve);
    free(zk);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage : %s <cas.tsv> <observe.tsv>\n", argv[0]);
        return 3;
    }
    FILE *cas = fopen(argv[1], "r");
    if (!cas) echec("ouverture", argv[1]);
    FILE *obs = fopen(argv[2], "w");
    if (!obs) echec("ouverture", argv[2]);
    fprintf(obs, "id\tcode\tduree_ms\tmessage\n");

    static char ligne[1 << 16];
    int nombre_cas = 0, crashes = 0, erreurs = 0;
    while (fgets(ligne, sizeof ligne, cas)) {
        if (!strchr(ligne, '\n') && !feof(cas)) echec("ligne trop longue", ligne);
        ligne[strcspn(ligne, "\r\n")] = '\0';
        if (ligne[0] == '\0') continue;
        char *champs[7];
        char *reste = ligne;
        for (int i = 0; i < 7; i++) {
            champs[i] = jeton(&reste, '\t');
            if (!champs[i]) echec("ligne incomplète", ligne);
        }
        const char *id = champs[0];
        uint32_t arg1 = (uint32_t)nombre(champs[5], "arg1");
        uint32_t arg2 = (uint32_t)nombre(champs[6], "arg2");

        struct resultat r;
        memset(&r, 0, sizeof r);
#ifndef _WIN32
        int fds[2];
        if (pipe(fds) != 0) echec("pipe", id);
        pid_t pid = fork();
        if (pid < 0) echec("fork", id);
        if (pid == 0) {
            /* Fils : exécute le cas et transmet le résultat au parent. */
            close(fds[0]);
            fd_resultat = fds[1];
            executer(id, champs[1], champs[2], champs[3], champs[4], arg1, arg2, &r);
            transmettre(&r);
            _exit(0);
        }
        close(fds[1]);
        ssize_t lus = 0, n;
        while ((n = read(fds[0], (char *)&r + lus, sizeof r - (size_t)lus)) > 0) lus += n;
        close(fds[0]);
        int status = 0;
        waitpid(pid, &status, 0);
        if (lus != (ssize_t)sizeof r) {
            memset(&r, 0, sizeof r);
            if (WIFSIGNALED(status)) {
                r.signal = WTERMSIG(status);
                snprintf(r.message, sizeof r.message, "processus tué par le signal %d", r.signal);
            } else {
                r.code = -1;
                snprintf(r.message, sizeof r.message, "fils terminé sans résultat (code %d)",
                         WIFEXITED(status) ? WEXITSTATUS(status) : -1);
            }
        }
#else
        executer(id, champs[1], champs[2], champs[3], champs[4], arg1, arg2, &r);
#endif

        /* Assainit le message pour tenir sur une ligne TSV. */
        r.message[sizeof r.message - 1] = '\0';
        for (char *c = r.message; *c; c++)
            if (*c == '\t' || *c == '\n' || *c == '\r') *c = ' ';

        if (r.signal != 0) {
            fprintf(obs, "%s\tCRASH\t%d\t%s\n", id, r.signal, r.message);
            crashes++;
        } else if (r.code == -1) {
            fprintf(obs, "%s\tERREUR\t0\t%s\n", id, r.message);
            erreurs++;
        } else {
            fprintf(obs, "%s\t%d\t%.1f\t%s\n", id, r.code, r.duree_ms, r.message);
        }
        fflush(obs);
        if (nombre_cas % 1000 == 0)
            printf("%d cas… (dernier : %s)\n", nombre_cas, id);
        nombre_cas++;
    }
    fclose(cas);
    fclose(obs);
    printf("%d cas exécutés, %d crashs, %d erreurs du harnais\n", nombre_cas, crashes, erreurs);
    return (crashes || erreurs) ? 1 : 0;
}
