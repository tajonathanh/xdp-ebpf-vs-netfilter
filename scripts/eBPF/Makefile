# ==============================================================================
# Makefile pour la compilation statique des programmes XDP/eBPF (Style libbpf)
# 100% compilation en bytecode BPF (clang -target bpf) : AUCUNE logique JIT.
# Les .o produits ici sont chargés tels quels par main_xdp.py via BPF(bpf_obj=...)
# ==============================================================================

SHELL := /bin/bash

# Variables de compilation
CC      := clang
# -O2 est exigé par le vérifieur eBPF, -target bpf génère directement le bytecode
CFLAGS  := -O2 -g -target bpf -Wall

# Chemins d'inclusion (INCLUDES)
# Le triplet multiarch (ex: x86_64-linux-gnu) est détecté dynamiquement pour
# rester portable entre x86_64 / arm64, au lieu d'être figé en dur.
MULTIARCH := $(shell dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || $(CC) -dumpmachine 2>/dev/null || uname -m)
INCLUDES  := -I/usr/include -I/usr/include/$(MULTIARCH)
ifneq ($(wildcard /usr/include/bpf),)
INCLUDES  += -I/usr/include/bpf
endif

# Fichiers sources et cibles
SRCS := firewall.c dpi.c rate_limiter.c combined.c
OBJS := $(SRCS:.c=.o)

# Cible par défaut
all: check-toolchain $(OBJS)
	@echo "[OK] Compilation statique eBPF terminée avec succès !"

# Vérifie que la toolchain nécessaire est présente avant de compiler,
# pour échouer avec un message clair plutôt qu'une erreur clang cryptique.
check-toolchain:
	@command -v $(CC) >/dev/null 2>&1 || { \
		echo "[ERREUR] '$(CC)' est introuvable."; \
		echo "         Installez-le avec : sudo apt install clang"; \
		exit 1; \
	}
	@test -f /usr/include/linux/bpf.h || { \
		echo "[ERREUR] En-têtes noyau introuvables (/usr/include/linux/bpf.h)."; \
		echo "         Installez-les avec : sudo apt install linux-libc-dev libbpf-dev"; \
		exit 1; \
	}

# Règle de compilation générique pour les fichiers objets ELF (.o)
%.o: %.c common.h
	@echo "  CC      $@"
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Cible de nettoyage
clean:
	rm -f $(OBJS)
	@echo "[OK] Nettoyage des objets eBPF effectué."

.PHONY: all clean check-toolchain