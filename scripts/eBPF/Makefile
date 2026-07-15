# ==============================================================================
# Makefile pour la compilation statique des programmes XDP/eBPF (Style libbpf)
# ==============================================================================

# Variables de compilation
CC = clang
# -O2 est exigé par le vérifieur eBPF, -target bpf génère le bytecode
CFLAGS = -O2 -g -target bpf -Wall

# Chemins d'inclusion (INCLUDES)
# Le dernier chemin (x86_64-linux-gnu) est crucial pour trouver <asm/types.h> sur Ubuntu/Debian
INCLUDES = -I/usr/include -I/usr/include/bpf -I/usr/include/x86_64-linux-gnu

# Fichiers sources et cibles
SRCS = firewall.c dpi.c rate_limiter.c combined.c
OBJS = $(SRCS:.c=.o)

# Cible par défaut
all: $(OBJS)
	@echo "[OK] Compilation statique eBPF terminée avec succès !"

# Règle de compilation générique pour les fichiers objets ELF (.o)
%.o: %.c common.h
	@echo "  CC      $@"
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Cible de nettoyage
clean:
	rm -f *.o
	@echo "[OK] Nettoyage des objets eBPF effectué."

.PHONY: all clean