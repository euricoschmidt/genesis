/*
 * Copyright (c) 1988 Eurico Schmidt <euricosalvesschmidt@gmail.com>.
 * Todos os direitos reservados. Consulte o arquivo LICENSE.
 *
 * Exemplo 04: Assinatura Simétrica de 512 bits (Tgenesis_sign / Tgenesis_verify).
 * Demonstra assinatura one-shot, streaming e detecção de adulteração.
 *
 * Compilar com pacote instalado:
 *   cc 04_sym_sign.c $(pkg-config --cflags --libs libgenesis) -o 04_sym_sign
 */
#include <stdio.h>
#include <string.h>

#include <genesis.h>

int main(void) {
	Tgenesis_cert cert;
	if (Tgenesis_cert_generate(&cert) != GENESIS_OK) return 1;

	const char *p1 = "Registro financeiro #1042 | ";
	const char *p2 = "Valor: 1500.00 BRL";
	char msg[128];
	snprintf(msg, sizeof(msg), "%s%s", p1, p2);
	size_t len = strlen(msg);

	/* 1. Assinatura one-shot */
	uint8_t sig_one[GENESIS_SIG_BYTES];
	Tgenesis_sign(&cert, msg, len, sig_one);

	/* 2. Assinatura em streaming */
	uint8_t sig_stream[GENESIS_SIG_BYTES];
	Tgenesis_sponge s;
	Tgenesis_sign_init(&s, &cert);
	Tgenesis_sign_update(&s, p1, strlen(p1));
	Tgenesis_sign_update(&s, p2, strlen(p2));
	Tgenesis_sign_final(&s, sig_stream);

	if (memcmp(sig_one, sig_stream, GENESIS_SIG_BYTES) != 0) {
		fprintf(stderr, "ERRO: assinaturas one-shot e streaming diferem\n");
		return 1;
	}

	/* 3. Verificação legítima */
	if (Tgenesis_verify(&cert, msg, len, sig_one) != GENESIS_OK) {
		fprintf(stderr, "ERRO: verificacao falhou\n");
		return 1;
	}
	printf("[OK] Assinatura simetrica de 512 bits validada\n");

	/* 4. Verificação após adulteração de 1 byte */
	msg[len - 1] = 'X';
	if (Tgenesis_verify(&cert, msg, len, sig_one) != GENESIS_ERR_AUTH) {
		fprintf(stderr, "ERRO: adulteracao nao detectada\n");
		return 1;
	}
	printf("[OK] Adulteracao detectada com sucesso (GENESIS_ERR_AUTH)\n");

	Tgenesis_cert_wipe(&cert);
	return 0;
}
