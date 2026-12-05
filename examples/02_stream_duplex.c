/*
 * Copyright (c) 1988 Eurico Schmidt <euricosalvesschmidt@gmail.com>.
 * Todos os direitos reservados. Consulte o arquivo LICENSE.
 *
 * Exemplo 02: Cifra de Fluxo Full-Duplex (Tgenesis_init_duplex, crypt, decrypt).
 * Demonstra troca bidirecional cliente <-> servidor com nonces independentes
 * e leitura/escrita em fragmentos de tamanhos diferentes.
 *
 * Compilar com pacote instalado:
 *   cc 02_stream_duplex.c $(pkg-config --cflags --libs libgenesis) -o 02_stream_duplex
 */
#include <stdio.h>
#include <string.h>

#include <genesis.h>

int main(void) {
	Tgenesis_cert cert;
	if (Tgenesis_cert_generate(&cert) != GENESIS_OK) {
		fprintf(stderr, "erro ao gerar chave de 2048 bits\n");
		return 1;
	}

	/* Cada ponta gera um nonce de 192 bits para o seu sentido de envio (TX) */
	uint8_t nonce_cli[GENESIS_NONCE_BYTES];
	uint8_t nonce_srv[GENESIS_NONCE_BYTES];
	if (Tgenesis_nonce_generate(nonce_cli) != GENESIS_OK ||
	    Tgenesis_nonce_generate(nonce_srv) != GENESIS_OK) {
		fprintf(stderr, "erro ao gerar nonces\n");
		return 1;
	}

	Tgenesis cliente, servidor;
	/* Cliente: recebe com nonce_srv, envia com nonce_cli */
	if (Tgenesis_init_duplex(&cliente, &cert, nonce_srv, nonce_cli) != GENESIS_OK) return 1;
	/* Servidor: recebe com nonce_cli, envia com nonce_srv */
	if (Tgenesis_init_duplex(&servidor, &cert, nonce_cli, nonce_srv) != GENESIS_OK) return 1;

	/* Sentido 1: Cliente -> Servidor (cifrado em pedaços de 7 bytes, decifrado inteiro) */
	const char *req_orig = "GET /api/v1/status HTTP/1.1\r\nHost: genesis.local\r\n\r\n";
	uint8_t req[128];
	size_t req_len = strlen(req_orig);
	memcpy(req, req_orig, req_len);

	for (size_t off = 0; off < req_len; ) {
		size_t step = (req_len - off < 7) ? (req_len - off) : 7;
		Tgenesis_crypt(&cliente, req + off, step);
		off += step;
	}
	Tgenesis_decrypt(&servidor, req, req_len);
	if (memcmp(req, req_orig, req_len) != 0) {
		fprintf(stderr, "ERRO na decifragem Cliente->Servidor\n");
		return 1;
	}
	printf("[OK] Cliente -> Servidor: %.*s", (int)req_len, (char *)req);

	/* Sentido 2: Servidor -> Cliente (chave/fluxo independente do sentido 1) */
	const char *rsp_orig = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nGenesis OK\n";
	uint8_t rsp[128];
	size_t rsp_len = strlen(rsp_orig);
	memcpy(rsp, rsp_orig, rsp_len);

	Tgenesis_crypt(&servidor, rsp, rsp_len);
	for (size_t off = 0; off < rsp_len; ) {
		size_t step = (rsp_len - off < 11) ? (rsp_len - off) : 11;
		Tgenesis_decrypt(&cliente, rsp + off, step);
		off += step;
	}
	if (memcmp(rsp, rsp_orig, rsp_len) != 0) {
		fprintf(stderr, "ERRO na decifragem Servidor->Cliente\n");
		return 1;
	}
	printf("[OK] Servidor -> Cliente: %.*s", (int)rsp_len, (char *)rsp);

	Tgenesis_wipe(&cliente);
	Tgenesis_wipe(&servidor);
	Tgenesis_cert_wipe(&cert);
	return 0;
}
