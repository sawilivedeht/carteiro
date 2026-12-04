package platform

// O binário estático no Android não encontra o banco de fusos do sistema
// (/system/usr/share/zoneinfo/tzdata só é lido com GOOS=android). Embutir o
// tzdata (~450 KB) garante time.LoadLocation("America/Sao_Paulo") em todo alvo.
import _ "time/tzdata"
