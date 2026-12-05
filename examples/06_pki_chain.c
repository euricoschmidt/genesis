/*
 * Copyright (c) 1988 Eurico Schmidt <euricosalvesschmidt@gmail.com>.
 * Todos os direitos reservados. Consulte o arquivo LICENSE.
 *
 * Exemplo 06: Certificados Digitais Pós-Quânticos (Tgenesis_xcert) e Cadeia PKI.
 * Monta uma cadeia de 3 níveis:
 *   Root CA -> Intermediate CA -> Certificado de Hospedagem Web & Email
 * Salva fullchain.gxcert + root.gxcert e valida toda a cadeia.
 *
 * Compilar com pacote instalado:
 *   cc 06_pki_chain.c $(pkg-config --cflags --libs libgenesis) -o 06_pki_chain
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <genesis.h>

int main(void) {
	const char *root_path  = "/tmp/genesis_ex06_root.gxcert";
	const char *chain_path = "/tmp/genesis_ex06_fullchain.gxcert";

	Tgenesis_pq_pub  root_pub, inter_pub, svc_pub;
	Tgenesis_pq_priv root_priv, inter_priv, svc_priv;
	if (Tgenesis_pq_keygen(&root_pub, &root_priv) != GENESIS_OK ||
	    Tgenesis_pq_keygen(&inter_pub, &inter_priv) != GENESIS_OK ||
	    Tgenesis_pq_keygen(&svc_pub, &svc_priv) != GENESIS_OK) {
		fprintf(stderr, "erro ao gerar pares PQ da PKI\n");
		return 1;
	}

	int64_t now = (int64_t)time(NULL);
	Tgenesis_xcert root_ca, inter_ca, svc_cert;
	memset(&root_ca, 0, sizeof(root_ca));
	memset(&inter_ca, 0, sizeof(inter_ca));
	memset(&svc_cert, 0, sizeof(svc_cert));

	/* 1. Root CA autoassinada (10 anos) */
	strcpy(root_ca.subject_cn, "Genesis Example Root CA");
	strcpy(root_ca.subject_org, "Minha Organizacao");
	strcpy(root_ca.subject_country, "BR");
	root_ca.not_before = now - 60;
	root_ca.not_after  = now + 10LL * 365 * 86400;
	root_ca.usage      = GENESIS_USAGE_CA;
	if (Tgenesis_xcert_issue(&root_ca, &root_pub, NULL, &root_priv) != GENESIS_OK) return 1;

	/* 2. CA Intermediária assinada pela Root CA (5 anos) */
	strcpy(inter_ca.subject_cn, "Genesis Hosting & Mail Issuing CA");
	strcpy(inter_ca.subject_org, "Minha Organizacao");
	strcpy(inter_ca.subject_country, "BR");
	inter_ca.not_before = now - 60;
	inter_ca.not_after  = now + 5LL * 365 * 86400;
	inter_ca.usage      = GENESIS_USAGE_CA;
	if (Tgenesis_xcert_issue(&inter_ca, &inter_pub, &root_ca, &root_priv) != GENESIS_OK) return 1;

	/* 3. Certificado de Serviço (Hospedagem + Email) assinado pela Intermediária (1 ano) */
	strcpy(svc_cert.subject_cn, "mail.exemplo.com.br");
	strcpy(svc_cert.subject_org, "Exemplo Hospedagem Ltda");
	strcpy(svc_cert.subject_ou, "Infraestrutura");
	strcpy(svc_cert.subject_country, "BR");
	strcpy(svc_cert.subject_state, "SP");
	strcpy(svc_cert.subject_city, "Sao Paulo");
	strcpy(svc_cert.subject_email, "admin@exemplo.com.br");
	strcpy(svc_cert.san, "DNS:exemplo.com.br,DNS:www.exemplo.com.br,DNS:mail.exemplo.com.br,EMAIL:admin@exemplo.com.br");
	svc_cert.not_before = now - 60;
	svc_cert.not_after  = now + 365LL * 86400;
	svc_cert.usage      = GENESIS_USAGE_SERVER | GENESIS_USAGE_EMAIL;
	if (Tgenesis_xcert_issue(&svc_cert, &svc_pub, &inter_ca, &inter_priv) != GENESIS_OK) return 1;

	/* 4. Salva root.gxcert e fullchain.gxcert (folha + intermediária) */
	Tgenesis_xcert bundle[2] = { svc_cert, inter_ca };
	if (Tgenesis_xcert_save(&root_ca, root_path) != GENESIS_OK ||
	    Tgenesis_xcert_chain_save(bundle, 2, chain_path) != GENESIS_OK) {
		fprintf(stderr, "erro ao salvar certificados\n");
		return 1;
	}

	/* 5. Carrega e valida toda a cadeia para SERVER + EMAIL */
	Tgenesis_xcert loaded_root, loaded_chain[4];
	size_t count = 0;
	if (Tgenesis_xcert_load(&loaded_root, root_path) != GENESIS_OK ||
	    Tgenesis_xcert_chain_load(loaded_chain, 4, &count, chain_path) != GENESIS_OK) {
		fprintf(stderr, "erro ao carregar cadeia\n");
		return 1;
	}

	int rc = Tgenesis_xcert_verify_chain(loaded_chain, count, &loaded_root,
					     now, GENESIS_USAGE_SERVER | GENESIS_USAGE_EMAIL);
	if (rc != GENESIS_OK) {
		fprintf(stderr, "ERRO: validacao da cadeia falhou (%d)\n", rc);
		return 1;
	}
	printf("[OK] Cadeia PKI de 3 niveis validada (%zu certs no fullchain)\n", count);
	printf("     Titular : %s (%s)\n", loaded_chain[0].subject_cn, loaded_chain[0].subject_org);
	printf("     SAN     : %s\n", loaded_chain[0].san);
	printf("     Emissor : %s -> %s\n", loaded_chain[0].issuer_cn, loaded_root.subject_cn);

	remove(root_path);
	remove(chain_path);
	Tgenesis_pq_priv_wipe(&root_priv);
	Tgenesis_pq_priv_wipe(&inter_priv);
	Tgenesis_pq_priv_wipe(&svc_priv);
	return 0;
}
