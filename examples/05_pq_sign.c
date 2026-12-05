/*
 * Copyright (c) 1988 Eurico Schmidt <euricosalvesschmidt@gmail.com>.
 * Todos os direitos reservados. Consulte o arquivo LICENSE.
 *
 * Exemplo 05: Assinatura Assimétrica Pós-Quântica (Genesis-PQSign: WOTS+ + Merkle).
 * Demonstra geração do par (pública/privada), persistência PEM, assinatura com
 * avanço automático de folha e verificação usando APENAS a chave pública.
 *
 * Compilar com pacote instalado:
 *   cc 05_pq_sign.c $(pkg-config --cflags --libs libgenesis) -o 05_pq_sign
 */
#include <stdio.h>
#include <string.h>

#include <genesis.h>

int main(void) {
	const char *pub_path  = "/tmp/genesis_ex05.pub";
	const char *priv_path = "/tmp/genesis_ex05.priv";

	Tgenesis_pq_pub  pub, pub_loaded;
	Tgenesis_pq_priv priv, priv_loaded;
	Tgenesis_pq_sig  sig;

	/* 1. Gera par de chaves pós-quânticas (1024 assinaturas por par) */
	if (Tgenesis_pq_keygen(&pub, &priv) != GENESIS_OK) {
		fprintf(stderr, "erro ao gerar par PQ\n");
		return 1;
	}
	if (Tgenesis_pq_pub_save(&pub, pub_path) != GENESIS_OK ||
	    Tgenesis_pq_priv_save(&priv, priv_path) != GENESIS_OK) {
		fprintf(stderr, "erro ao salvar chaves PQ\n");
		return 1;
	}

	/* 2. Carrega chave privada do disco, assina e persiste o novo índice */
	if (Tgenesis_pq_priv_load(&priv_loaded, priv_path) != GENESIS_OK) return 1;
	const char *doc = "Contrato assinado com Genesis-PQSign (resistente a computacao quantica)";
	if (Tgenesis_pq_sign(&priv_loaded, doc, strlen(doc), &sig) != GENESIS_OK) {
		fprintf(stderr, "erro ao assinar documento\n");
		return 1;
	}
	/* Regra obrigatória: salvar priv imediatamente após assinar para não reutilizar a folha */
	if (Tgenesis_pq_priv_save(&priv_loaded, priv_path) != GENESIS_OK) return 1;

	/* 3. Verificador carrega APENAS a chave pública (72 bytes) */
	if (Tgenesis_pq_pub_load(&pub_loaded, pub_path) != GENESIS_OK) return 1;
	if (Tgenesis_pq_verify(&pub_loaded, doc, strlen(doc), &sig) != GENESIS_OK) {
		fprintf(stderr, "ERRO: assinatura PQ valida foi rejeitada\n");
		return 1;
	}
	printf("[OK] Assinatura PQ verificada (folha #%u, prox indice=%u, pub=%zu B, sig=%zu B)\n",
	       sig.index, priv_loaded.index, sizeof(pub_loaded), sizeof(sig));

	/* 4. Documento adulterado deve ser rejeitado */
	const char *doc_falso = "Contrato assinado com Genesis-PQSign (ADULTERADO)";
	if (Tgenesis_pq_verify(&pub_loaded, doc_falso, strlen(doc_falso), &sig) != GENESIS_ERR_AUTH) {
		fprintf(stderr, "ERRO: documento adulterado foi aceito!\n");
		return 1;
	}
	printf("[OK] Documento adulterado rejeitado (GENESIS_ERR_AUTH)\n");

	remove(pub_path);
	remove(priv_path);
	Tgenesis_pq_priv_wipe(&priv);
	Tgenesis_pq_priv_wipe(&priv_loaded);
	return 0;
}
