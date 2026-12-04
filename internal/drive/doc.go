// Package drive é o destino de backup no Google Drive (onda 2, junto com
// backup): REST mínimo, sem SDK do Google.
//
// Tarefas pendentes:
//   - Cliente com escopo drive.file (o app só enxerga o que criou), token
//     OAuth do dono no cofre (accounts.TokenSource) e platform.HTTPClient.
//   - Pastas por caminho ("Carteiro/<usuario>/objects/<hh>") com cache de IDs;
//     Has/List por consulta "name = ... and 'pai' in parents".
//   - Upload resumível em blocos (múltiplos de 256 KiB) com retry e backoff,
//     retomando do último byte confirmado; Get por alt=media; Delete.
//   - NewTarget implementa backup.Target.
//   - Testes com um Drive falso (httptest), incluindo falha no meio do upload.
package drive
