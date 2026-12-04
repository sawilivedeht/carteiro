package backup

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/carteiro-app/carteiro/internal/blob"
)

// SnapshotInfo resume um snapshot para seleção de retenção.
type SnapshotInfo struct {
	ID        string
	Key       string
	CreatedAt time.Time
	Seq       int64
}

// SelectRetention devolve o conjunto de IDs de snapshots a manter:
// os keepWeekly mais recentes por semana ISO (UTC) unidos aos keepMonthly
// mais recentes por mês calendário (UTC). O snapshot mais recente é sempre mantido.
func SelectRetention(snaps []SnapshotInfo, keepWeekly, keepMonthly int) map[string]bool {
	keep := make(map[string]bool)
	if len(snaps) == 0 {
		return keep
	}
	if keepWeekly <= 0 {
		keepWeekly = 4
	}
	if keepMonthly <= 0 {
		keepMonthly = 3
	}

	// Ordena do mais novo para o mais antigo (CreatedAt desc, Seq desc, ID desc).
	ordered := append([]SnapshotInfo(nil), snaps...)
	sort.Slice(ordered, func(i, j int) bool {
		if !ordered[i].CreatedAt.Equal(ordered[j].CreatedAt) {
			return ordered[i].CreatedAt.After(ordered[j].CreatedAt)
		}
		if ordered[i].Seq != ordered[j].Seq {
			return ordered[i].Seq > ordered[j].Seq
		}
		return ordered[i].ID > ordered[j].ID
	})

	// Sempre mantém o snapshot mais recente.
	keep[ordered[0].ID] = true

	type weekKey struct{ year, week int }
	weeksSeen := make(map[weekKey]bool, keepWeekly)
	for _, s := range ordered {
		y, w := s.CreatedAt.UTC().ISOWeek()
		wk := weekKey{y, w}
		if weeksSeen[wk] {
			continue
		}
		if len(weeksSeen) >= keepWeekly {
			break
		}
		weeksSeen[wk] = true
		keep[s.ID] = true
	}

	type monthKey struct {
		year  int
		month time.Month
	}
	monthsSeen := make(map[monthKey]bool, keepMonthly)
	for _, s := range ordered {
		t := s.CreatedAt.UTC()
		mk := monthKey{t.Year(), t.Month()}
		if monthsSeen[mk] {
			continue
		}
		if len(monthsSeen) >= keepMonthly {
			break
		}
		monthsSeen[mk] = true
		keep[s.ID] = true
	}

	return keep
}

// orphanSweepEvery é o intervalo máximo entre coletas de órfãos quando nenhum
// snapshot foi podado.
const orphanSweepEvery = 30 * 24 * time.Hour

// applyRetentionAndGC aplica a política de retenção (keepWeekly + keepMonthly)
// e executa mark-and-sweep de objetos órfãos da conta no destino.
// Só deve ser chamada após a gravação bem-sucedida de um snapshot novo e com o
// lock de (destino, conta) adquirido (lockTargetAccount): sem ele, o sweep
// apagaria objetos recém-enviados por outra execução que ainda não gravou o
// manifesto.
func (r *Runner) applyRetentionAndGC(ctx context.Context, t Target, acct string, id age.Identity, pub ed25519.PublicKey) (prunedSnaps, sweptObjects int, err error) {
	acctPrefix := r.accountPrefix(acct)
	snapPrefix := joinKey(acctPrefix, "snapshots") + "/"
	keys, err := t.List(ctx, snapPrefix)
	if err != nil {
		return 0, 0, fmt.Errorf("backup: listar snapshots para retenção: %w", err)
	}
	type loadedSnap struct {
		info     SnapshotInfo
		manifest Manifest
	}
	var loaded []loadedSnap
	for _, k := range keys {
		sid, ok := snapshotIDFromKey(k)
		if !ok {
			continue
		}
		rc, err := t.Get(ctx, k)
		if err != nil {
			return 0, 0, fmt.Errorf("backup: ler snapshot na retenção: %w", err)
		}
		m, err := openManifest(ctx, rc, id, pub, acct)
		_ = rc.Close()
		if err == nil {
			// Nome renomeado (fora da assinatura) também bloqueia a coleta.
			err = validateSnapshotID(sid, m)
		}
		if err != nil {
			// Por segurança, não coleta órfãos se algum manifesto não puder ser lido.
			return 0, 0, fmt.Errorf("backup: abrir snapshot na retenção: %w", err)
		}
		loaded = append(loaded, loadedSnap{
			info: SnapshotInfo{
				ID:        sid,
				Key:       k,
				CreatedAt: m.CreatedAt,
				Seq:       m.Seq,
			},
			manifest: m,
		})
	}
	if len(loaded) == 0 {
		return 0, 0, nil
	}

	infos := make([]SnapshotInfo, len(loaded))
	for i, s := range loaded {
		infos[i] = s.info
	}
	keepIDs := SelectRetention(infos, r.opt.KeepWeekly, r.opt.KeepMonthly)

	// Mark: reúne todos os HMACs e objetos de meta referenciados pelos snapshots mantidos.
	liveHMACs := make(map[string]struct{})
	liveMetas := make(map[string]struct{})
	var toDeleteSnaps []loadedSnap
	for _, s := range loaded {
		if keepIDs[s.info.ID] {
			for _, e := range s.manifest.Entries {
				if e.HMAC != "" {
					liveHMACs[e.HMAC] = struct{}{}
				}
			}
			if s.manifest.MetaObject != "" {
				liveMetas[joinKey(acctPrefix, s.manifest.MetaObject)] = struct{}{}
			}
		} else {
			toDeleteSnaps = append(toDeleteSnaps, s)
		}
	}

	// Remove snapshots expirados e seus objetos de meta (se não referenciados).
	for _, s := range toDeleteSnaps {
		if err := t.Delete(ctx, s.info.Key); err != nil {
			return prunedSnaps, sweptObjects, fmt.Errorf("backup: apagar snapshot expirado: %w", err)
		}
		prunedSnaps++
		if s.manifest.MetaObject != "" {
			metaKey := joinKey(acctPrefix, s.manifest.MetaObject)
			if _, stillUsed := liveMetas[metaKey]; !stillUsed {
				_ = t.Delete(ctx, metaKey)
			}
		}
	}

	// Listar todos os objetos do destino é caro (no Drive, uma chamada por pasta):
	// só vale quando algum snapshot saiu ou a última coleta já tem 30 dias.
	if prunedSnaps == 0 && r.db != nil {
		last, err := r.lastGCAt(ctx, t.Name(), acct)
		if err != nil {
			return prunedSnaps, sweptObjects, fmt.Errorf("backup: ler data da última coleta: %w", err)
		}
		if since := r.now().Sub(last); !last.IsZero() && since >= 0 && since < orphanSweepEvery {
			return prunedSnaps, sweptObjects, nil
		}
	}

	// Sweep: lista objetos da conta e remove os que não são referenciados por nenhum manifesto mantido.
	objPrefix := joinKey(acctPrefix, "objects") + "/"
	objKeys, err := t.List(ctx, objPrefix)
	if err != nil {
		return prunedSnaps, sweptObjects, fmt.Errorf("backup: listar objetos para coleta: %w", err)
	}
	if r.db != nil {
		// Até o fim da coleta, o registro pode divergir do destino (queda entre
		// apagar e esquecer, apagar que deu certo mas respondeu erro). Marcado
		// assim, o próximo backup reconcilia pela listagem e coleta de novo.
		if err := r.setSweepState(ctx, t.Name(), acct, false, time.Time{}); err != nil {
			return prunedSnaps, sweptObjects, fmt.Errorf("backup: marcar início da coleta: %w", err)
		}
	}
	var deletedKeys []string
	forget := func() error {
		if len(deletedKeys) == 0 || r.db == nil {
			return nil
		}
		// Mesmo numa interrupção, o que saiu do destino precisa sair do registro:
		// senão o próximo backup acha que o objeto ainda está lá e não o reenvia.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalWriteTimeout)
		defer cancel()
		return r.deleteBackupObjects(fctx, t.Name(), deletedKeys)
	}
	for _, okKey := range objKeys {
		h, ok := hmacFromObjectKey(okKey)
		if !ok {
			continue
		}
		if _, alive := liveHMACs[h]; alive {
			continue
		}
		if err := t.Delete(ctx, okKey); err != nil {
			return prunedSnaps, sweptObjects, errors.Join(fmt.Errorf("backup: apagar objeto órfão: %w", err), forget())
		}
		deletedKeys = append(deletedKeys, okKey)
		sweptObjects++
	}

	if err := forget(); err != nil {
		return prunedSnaps, sweptObjects, fmt.Errorf("backup: atualizar registro após a coleta: %w", err)
	}
	if r.db != nil {
		if err := r.setSweepState(ctx, t.Name(), acct, true, r.now()); err != nil {
			return prunedSnaps, sweptObjects, fmt.Errorf("backup: gravar data da coleta: %w", err)
		}
	}

	return prunedSnaps, sweptObjects, nil
}

func hmacFromObjectKey(key string) (string, bool) {
	base := key
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		base = key[i+1:]
	}
	if !strings.HasSuffix(base, blob.Ext) {
		return "", false
	}
	h := strings.TrimSuffix(base, blob.Ext)
	if !blob.ValidSHA(h) {
		return "", false
	}
	return h, true
}
