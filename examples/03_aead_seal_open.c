/*
 * Copyright (c) 1988 Eurico Schmidt <euricosalvesschmidt@gmail.com>.
 * Todos os direitos reservados. Consulte o arquivo LICENSE.
 *
 * Exemplo 03: AEAD Encrypt-then-MAC (Tgenesis_seal / Tgenesis_open).
 * Demonstra geração/persistência de chave de 2048 bits, cifragem autenticada
 * com AAD + tag de 256 bits e rejeição imediata em caso de adulteração.
 *
 * Compilar com pacote instalado:
 *   cc 03_aead_seal_open.c $(pkg-config --cflags --libs libgenesis) -o 03_aead_seal_open
 */
#include <stdio.h>
#include <string.h>

#include <genesis.h>

int main(void) {
	const char *key_path = "/tmp/genesis_ex03.gcert";
	Tgenesis_cert cert, loaded;

	/* 1. Gera e salva a chave de 2048 bits em formato PEM (permissão 0600) */
	if (Tgenesis_cert_generate(&cert) != GENESIS_OK ||
	    Tgenesis_cert_save(&cert, key_path) != GENESIS_OK ||
	    Tgenesis_cert_load(&loaded, key_path) != GENESIS_OK) {
		fprintf(stderr, "erro na gestao da chave 2048 bits\n");
		return 1;
	}
	remove(key_path);

	/* 2. Prepara mensagem, AAD (metadados autenticados) e nonce de 192 bits */
	uint8_t nonce[GENESIS_NONCE_BYTES];
	uint8_t tag[GENESIS_TAG_BYTES];
	if (Tgenesis_nonce_generate(nonce) != GENESIS_OK) return 1;

	const char *aad = "proto=genesis-v2;canal=backup;seq=99";
	const char *texto = "Payload confidencial autenticado com tag de 256 bits.";
	uint8_t buf[128];
	size_t len = strlen(texto);
	memcpy(buf, texto, len);

	/* 3. Sela (cifra in-place + gera tag de 256 bits) */
	Tgenesis_seal(&cert, nonce, aad, strlen(aad), buf, len, tag);

	/* 4. Simula adulteração de 1 bit no ciphertext — deve ser rejeitado */
	buf[10] ^= 0x01;
	if (Tgenesis_open(&loaded, nonce, aad, strlen(aad), buf, len, tag) != GENESIS_ERR_AUTH) {
		fprintf(stderr, "ERRO: adulteracao nao detectada!\n");
		return 1;
	}
	printf("[OK] Adulteracao de 1 bit no ciphertext rejeitada (GENESIS_ERR_AUTH)\n");
	buf[10] ^= 0x01; /* restaura */

	/* 5. Abertura legítima */
	if (Tgenesis_open(&loaded, nonce, aad, strlen(aad), buf, len, tag) != GENESIS_OK) {
		fprintf(stderr, "ERRO: falha na abertura legitima!\n");
		return 1;
	}
	printf("[OK] Mensagem autenticada e decifrada: %.*s\n", (int)len, (char *)buf);

	Tgenesis_cert_wipe(&cert);
	Tgenesis_cert_wipe(&loaded);
	return 0;
}
