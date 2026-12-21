/*
 * Harnais de l'étape 3 : appelle l'interface C officielle du vérificateur (libzk_pow_ffi.a,
 * en-tête zk_pow_ffi.h généré par cbindgen) pour chaque cas de cas.tsv.
 *
 * Usage : harnais <cas.tsv> <observe.tsv>
 * Les chemins de fichiers de cas.tsv sont relatifs au répertoire courant.
 *
 * Colonnes de cas.tsv (séparées par des tabulations) :
 *   id  fonction  en-tête  publique  preuve  arg1  arg2
 *   fonction : zk1, zk2, zk3 (verify_zk_proof_v1/_v2/_v3), zk2n, zk3n (variantes _with_nbits,
 *              arg1 = nbits_override), plain (verify_plain_proof_ffi, arg1 = cert_version,
 *              arg2 = nbits_override), rang (check_rank_penalty, arg1 = nbits)
 *   en-tête  : « nul » ou version:prev_hex:merkle_hex:timestamp:nbits, hachages déjà dans l'ordre
 *              attendu par IncompleteBlockHeader
 *   publique, preuve : chemin d'un fichier, « vide » (pointeur valide, longueur 0) ou « - »
 *
 * Sortie : id, code de retour, durée en millisecondes, message d'erreur écrit par la bibliothèque.
 * Le harnais ne juge rien : la comparaison aux attendus est faite par matrice.py.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "zk_pow_ffi.h"

static void echec(const char *quoi, const char *detail) {
    fprintf(stderr, "harnais : %s : %s\n", quoi, detail);
    exit(3);
}

/* Lit un fichier entier. « vide » donne un tampon valide de longueur 0. */
static unsigned char *lire(const char *chemin, size_t *len) {
    if (strcmp(chemin, "vide") == 0) {
        *len = 0;
        unsigned char *p = malloc(1);
        if (!p) echec("mémoire", chemin);
        return p;
    }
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

/* « nul » → NULL ; sinon version:prev:merkle:timestamp:nbits. */
static IncompleteBlockHeader *entete(char *texte, IncompleteBlockHeader *h) {
    if (strcmp(texte, "nul") == 0) return NULL;
    char *champs[5];
    char *reste = texte;
    for (int i = 0; i < 5; i++) {
        champs[i] = jeton(&reste, ':');
        if (!champs[i]) echec("en-tête incomplet", texte);
    }
    memset(h, 0, sizeof *h);
    h->version = (uint32_t)strtoul(champs[0], NULL, 0);
    hex(champs[1], h->prev_block, sizeof h->prev_block);
    hex(champs[2], h->merkle_root, sizeof h->merkle_root);
    h->timestamp = (uint32_t)strtoul(champs[3], NULL, 0);
    h->nbits = (uint32_t)strtoul(champs[4], NULL, 0);
    return h;
}

static double maintenant_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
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
    int nombre = 0;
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
        const char *id = champs[0], *fonction = champs[1];
        uint32_t arg1 = (uint32_t)strtoul(champs[5], NULL, 0);
        uint32_t arg2 = (uint32_t)strtoul(champs[6], NULL, 0);

        IncompleteBlockHeader h_stock;
        IncompleteBlockHeader *h = entete(champs[2], &h_stock);

        size_t n_pub = 0, n_preuve = 0;
        unsigned char *pub = strcmp(champs[3], "-") ? lire(champs[3], &n_pub) : NULL;
        unsigned char *preuve = strcmp(champs[4], "-") ? lire(champs[4], &n_preuve) : NULL;

        CZKProof *zk = calloc(1, sizeof *zk);
        if (!zk) echec("mémoire", id);
        if (pub) {
            if (n_pub > sizeof zk->public_data) echec("données publiques trop longues pour CZKProof", id);
            memcpy(zk->public_data, pub, n_pub);
            zk->public_data_len = n_pub;
        }
        zk->proof_blob = preuve;
        zk->proof_blob_len = n_preuve;

        char erreur[ERROR_MSG_MAX_SIZE];
        memset(erreur, 0, sizeof erreur);
        int32_t code;
        double debut = maintenant_ms();
        if (strcmp(fonction, "zk1") == 0) {
            code = verify_zk_proof_v1(h, zk, erreur);
        } else if (strcmp(fonction, "zk2") == 0) {
            code = verify_zk_proof_v2(h, zk, erreur);
        } else if (strcmp(fonction, "zk3") == 0) {
            code = verify_zk_proof_v3(h, zk, erreur);
        } else if (strcmp(fonction, "zk2n") == 0) {
            code = verify_zk_proof_v2_with_nbits(h, zk, arg1, erreur);
        } else if (strcmp(fonction, "zk3n") == 0) {
            code = verify_zk_proof_v3_with_nbits(h, zk, arg1, erreur);
        } else if (strcmp(fonction, "plain") == 0) {
            code = verify_plain_proof_ffi(h, preuve, n_preuve, arg1, arg2, erreur);
        } else if (strcmp(fonction, "rang") == 0) {
            code = check_rank_penalty(arg1, pub, n_pub, erreur);
        } else {
            echec("fonction inconnue", fonction);
            return 3;
        }
        double duree = maintenant_ms() - debut;

        erreur[sizeof erreur - 1] = '\0';
        for (char *c = erreur; *c; c++)
            if (*c == '\t' || *c == '\n' || *c == '\r') *c = ' ';
        fprintf(obs, "%s\t%d\t%.1f\t%s\n", id, code, duree, erreur);
        fflush(obs);
        printf("%-34s %-5s code=%d %8.1f ms  %s\n", id, fonction, code, duree, erreur);
        fflush(stdout);

        free(pub);
        free(preuve);
        free(zk);
        nombre++;
    }
    fclose(cas);
    fclose(obs);
    printf("%d cas exécutés\n", nombre);
    return 0;
}
