package mailsync

import (
	"context"
	"math"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

const (
	// triagePendingGrace é a idade mínima de uma mensagem sem classificação
	// para ser tratada como "triagem perdida".
	triagePendingGrace = 2 * time.Minute

	// triagePendingBatch é quantas mensagens sem triagem são lidas por lote.
	triagePendingBatch = 200

	// triagePendingMaxBatches limita o trabalho de uma sincronização (10.000
	// mensagens); o que sobrar fica para a próxima.
	triagePendingMaxBatches = 50
)

// triagePending tria as mensagens da conta que foram gravadas mas nunca
// receberam classificação. Isso acontece quando o processo cai (ou o contexto é
// cancelado, ou o banco está ocupado) entre a gravação da mensagem e o Sink:
// na sincronização seguinte o UID já existe e seria pulado para sempre.
//
// Roda em lotes, da mensagem mais nova para a mais antiga; uma falha numa
// mensagem é registrada e não impede as demais. Devolve quantas foram trabalhadas.
func (s *Syncer) triagePending(ctx context.Context, acct core.AccountID) (int, error) {
	if s.sink == nil {
		return 0, nil
	}
	done := 0
	cursor := int64(math.MaxInt64)
	for batch := 0; batch < triagePendingMaxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return done, err
		}
		// created_at vem do relógio do banco (real). Mensagens de poucos minutos
		// podem estar no meio de um lote em andamento (o Sink só roda no fim dele,
		// possivelmente em outra conexão): ficam para a próxima vez.
		cutoff := time.Now().Add(-triagePendingGrace).UnixMilli()
		rows, err := s.db.Read.QueryContext(ctx,
			`SELECT m.id FROM messages m
			 LEFT JOIN classifications c ON c.message_id = m.id
			 WHERE m.account_id = ? AND c.message_id IS NULL AND m.id < ? AND m.created_at <= ?
			 ORDER BY m.id DESC LIMIT ?`, int64(acct), cursor, cutoff, triagePendingBatch)
		if err != nil {
			return done, err
		}
		var ids []core.MessageID
		for rows.Next() {
			var id core.MessageID
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return done, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return done, err
		}
		if len(ids) == 0 {
			break
		}
		cursor = int64(ids[len(ids)-1])
		for _, id := range ids {
			if err := s.sink.Ingested(ctx, id); err != nil {
				if ctx.Err() != nil {
					return done, ctx.Err()
				}
				s.log.Warn("triagem de mensagem pendente falhou; tentará na próxima sincronização",
					"account_id", acct, "message_id", id, "err", err)
				continue
			}
			done++
		}
		if len(ids) < triagePendingBatch {
			break
		}
	}
	return done, nil
}
