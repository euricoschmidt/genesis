/*
 * Copyright (c) 1988 Eurico Schmidt <euricosalvesschmidt@gmail.com>.
 * Todos os direitos reservados. Consulte o arquivo LICENSE.
 *
 * Exemplo 01: Genesis-Hash (512 bits) — one-shot, streaming e efeito avalanche.
 *
 * Compilar com pacote instalado:
 *   cc 01_hash.c $(pkg-config --cflags --libs libgenesis) -o 01_hash
 */
#include <stdio.h>
#include <string.h>

#include <genesis.h>

static void print_hex(const uint8_t *buf, size_t len) {
	for (size_t i = 0; i < len; i++) {
		printf("%02x", buf[i]);
	}
	putchar('\n');
}

int main(void) {
	const char *parte1 = "Genesis v2 - ";
	const char *parte2 = "Hash criptografico proprio de 512 bits (esponja 2048 bits)";
	char completa[256];
	snprintf(completa, sizeof(completa), "%s%s", parte1, parte2);

	uint8_t h_oneshot[GENESIS_HASH_BYTES];
	uint8_t h_stream[GENESIS_HASH_BYTES];
	uint8_t h_mod[GENESIS_HASH_BYTES];

	/* 1. Modo one-shot */
	Tgenesis_hash(completa, strlen(completa), h_oneshot);
	printf("One-shot : ");
	print_hex(h_oneshot, sizeof(h_oneshot));

	/* 2. Modo streaming (ideal para arquivos grandes ou buffers fragmentados) */
	Tgenesis_sponge sp;
	Tgenesis_hash_init(&sp);
	Tgenesis_hash_update(&sp, parte1, strlen(parte1));
	Tgenesis_hash_update(&sp, parte2, strlen(parte2));
	Tgenesis_hash_final(&sp, h_stream);
	printf("Streaming: ");
	print_hex(h_stream, sizeof(h_stream));

	if (memcmp(h_oneshot, h_stream, GENESIS_HASH_BYTES) != 0) {
		fprintf(stderr, "ERRO: hashes divergentes!\n");
		return 1;
	}

	/* 3. Efeito avalanche: alterar 1 único bit na entrada */
	completa[0] ^= 0x01;
	Tgenesis_hash(completa, strlen(completa), h_mod);
	printf("1 bit alt: ");
	print_hex(h_mod, sizeof(h_mod));

	int bits_diff = 0;
	for (size_t i = 0; i < GENESIS_HASH_BYTES; i++) {
		uint8_t x = (uint8_t)(h_oneshot[i] ^ h_mod[i]);
		while (x) {
			bits_diff += x & 1;
			x >>= 1;
		}
	}
	printf("[OK] Streaming == one-shot | Avalanche: %d/512 bits alterados\n", bits_diff);
	return 0;
}
