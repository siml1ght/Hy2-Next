# Hy2-Next Protocol Specification (v0.19.0)

> **Статус:** рабочая спецификация бета-версии **`v0.19.0`** (актуальные обновления поверх базового черновика `v0.1`).  
> **Область применения:** прямое соединение `Клиент ↔ VPS` (без РФ-релеев и без задачи обхода жёстких «белых списков» по CIDR).
> **Актуальная сводка реализации:**
> - **Handshake:** переменная длина (`178–538 B ↔ 150–470 B`, HMAC-SHA256 + случайный падинг) + `ReplayCache` + мгновенный fail-open на HTTP-зондах + async `peekTLSListener` (`0x16` → TLS, прочее → HTTP decoy).
> - **Внешний UDP-слой (`ObfsPacketConn v2`):** `AES-256-CTR` + `16 B` random IV + `0..64 B` случайного trailing-паддинга (`ObfsModeRaw`, default) либо валидный **20-байтовый RFC 5389 STUN-заголовок** (`ObfsModeSTUN`: случайный тип `{0x0001, 0x0011, 0x0101}`, length `% 4 == 0`, cookie `0x2112A442`, случайный 12-байтовый Transaction ID). `DisablePathMTUDiscovery` удерживает пакеты `<= 1420 B`.
> - **Криптография:** строго TLS 1.3 (отказ от TLS 1.2 после handshake, сохранение браузерного `ALPN ["h2","http/1.1"]` в `uTLS`) + `AES-256-GCM` (без ChaCha20), обязательный RFC 8446 §7.5 `TLS Exporter Binding`, ротация ключей `FrameTypeRekey` с рандомным паддингом (`39–263 B` body каждые `1 GiB`).
> - **Lifecycle:** `-io-timeout 10m` по умолчанию, graceful `FIN` drain (write-half держится открытым до peer `FIN` или 2-го idle-таймаута), безопасный `Session Churn` (`defaultRetireGrace = 0`), `HandshakeTimeout` на этапе negotiation, `-quic-obfs-psk` (fail-closed в multi-user).
> - **Экспериментальный 3-й транспорт:** `hynext/http_transport.go` (`net.Conn`, POST-only creation, cap/TTL, `410 Gone`, jittered `204` backoff) — пока только как библиотека, не подключён в CLI.

---

## 1. Модель угроз и цели

`HyNext` проектируется как транспортный слой следующего поколения поверх проверенной криптографии (TLS 1.3 / AEAD), нацеленный на **четыре реальных механизма фильтрации ТСПУ**:

1. **Парсеры первого пакета (`EcoFilter` / DPI):** анализ `TLS ClientHello`, `QUIC Initial`, характерных заголовков и открытого `POST /auth`.
2. **Окно отсечки (`6–16 KB cut` / freeze):** разрешение рукопожатия и коротких проб с последующим молчаливым отбрасыванием (`drop`) пакетов потока после накопления первых 6–34 КБ (~10–25 пакетов).
3. **Потоковые ML-классификаторы (Flow ML):** анализ распределения длин пакетов, межпакетных интервалов (IAT), длительности сессии, соотношения `up/down`, аномальной «плоской» энтропии (~8.0 бит/байт от XOR-шума вроде `salamander`) и характерной «полки» `Brutal` congestion control.
4. **Active Probing:** отправка пробных запросов к подозрительным IP и мгновенная демаскировка по `401`, `407`, `502`, `TCP RST`, нестандартным ошибкам или пустому порту.

### Что НЕ входит в `0.1`
- Своя криптография (запрещено; используются только стандартные примитивы Go stdlib / `crypto/*`).
- Обход региональных «белых списков» по IP/CIDR.
- Полноценные реализации `Protocol-Hopping`, `Adaptive CC`, `Seamless UDP↔TCP` и `raw desync` — в `0.1` они зафиксированы **только как Go-интерфейсы**.

---

## 2. Архитектура слоёв

```mermaid
flowchart TD
    A["Application Stream (TCP / SOCKS / HTTP)"] --> B["Session Layer (0.1 basic / 0.2 Seamless UDP↔TCP)"]
    B --> C["ProtocolHopper Interface (0.2+)"]
    C --> D["Mimic Framer (.mimic JSON profile)"]
    D --> E["CongestionController Interface (0.2+)"]
    E --> F["PacketDesync Interface (0.2+)"]
    F --> G["Zero-Signature Handshake & Decoy Fallback"]
    G --> H["Network (TCP / UDP)"]
```

В `0.1` полностью реализованы:
- **Zero-Signature Handshake + Decoy Fallback** (включая защиту от replay и timing attacks);
- **`.mimic` JSON loader, валидатор и простой framer/shaper** (распределение длин, паддинг, энтропийная оболочка);
- **Сервер + тестовый клиент** с передачей `1 / 6 / 16 / 32 / 64 КБ` и детекцией зависания/обрыва (cut/freeze timeout);
- **Интерфейсы** для будущих слоёв (`ProtocolHopper`, `CongestionController`, `TransportMux`, `PacketDesync`).

---

## 3. Zero-Signature Handshake и Decoy Fallback

### 3.1. Цель
Убрать любой узнаваемый «прокси-сигнал» до подтверждения криптографического знания PSK:
- нет `POST /auth` и нет явного поля `protocol: hynext`;
- нет `401`, `407`, `502` и нет `TCP RST` (`SetLinger(0)`);
- любой некорректный, устаревший, повторённый (replay) или случайный запрос **прозрачно уходит в `DecoyHandler`**.

### 3.2. Формат первого пакета (Client Hello Envelope)
В прототипе `0.1` поверх потокового транспорта клиент отправляет заголовок фиксированного минимального размера, замаскированный под префикс обычного запроса (или бинарный конверт внутри обычного HTTP-запроса при работе через `HTTP`-обёртку):

```
[MagicPrefix (variable, opaque bytes — например, "GET /" или mimic header)]
[SessionNonce : 16 bytes, crypto/rand]
[Timestamp    : 8 bytes, big-endian int64 Unix seconds]
[Tag          : 32 bytes, HMAC-SHA256(derivedKey, "hynext-hs-v1" || Timestamp || SessionNonce)]
```

На уровне `0.1` для чистоты тестирования используется бинарный префикс `WireHandshake`:
- **Размер конверта:** базовое аутентифицированное ядро `56 bytes` (`16 nonce + 8 timestamp + 32 tag`); в `v0.15+` к нему добавляется случайный падинг (`178–538 B` клиент / `150–470 B` сервер), чтобы убрать фиксированную сигнатуру длин.
- **Ключ рукопожатия:** `derivedKey = HMAC-SHA256(PSK, "hynext-psk-derive-v1")`.
- **Проверка времени:** `|serverNow - timestamp| <= MaxClockSkew` (по умолчанию `30s`).
- **Сравнение `Tag`:** строго `hmac.Equal` (constant-time).
- **Replay-защита:** сервер хранит `seenNonces` с TTL = `2 * MaxClockSkew` и жёстким лимитом размера (`MaxReplayEntries`, по умолчанию `16384` с вытеснением истёкших записей). Повторный `SessionNonce` **всегда** считается неавторизованным и **тихо отправляется в decoy**.
- **При провале чтения / таймауте / коротком пакете / неверном теге / replay:**
  - уже прочитанные байты **возвращаются в поток (`replayConn`)**, чтобы `DecoyHandler` получил запрос целиком, как будто прокси-слоя вообще не существует;
  - соединение передаётся в `DecoyHandler` (если не задан — отдаётся минимальный нейтральный HTTP `200 OK` без заголовка `Server` и без упоминаний `hynext`/`proxy`).
- **При успехе:** сервер отвечает коротким подтверждением:
  ```
  [ServerNonce : 16 bytes]
  [ServerTag   : 32 bytes, HMAC-SHA256(derivedKey, "hynext-hs-ack-v1" || ClientNonce || ServerNonce)]
  ```
  Клиент проверяет `ServerTag` через `hmac.Equal`. После этого обе стороны выводят **сессионный ключ** и открывают зашифрованный фрейминг (или в `0.1` — `mimic`-кадры с проверкой целостности).

---

## 4. Формат `.mimic` (JSON v1)

Файл `.mimic` описывает статистическую «форму» трафика, **без хранения пользовательских данных**:

```json
{
  "version": 1,
  "name": "http3-cdn-light",
  "mode": "http3-cdn",
  "max_payload": 1200,
  "padding": {
    "min_frame": 160,
    "max_frame": 1280,
    "target_buckets": [
      { "size": 256,  "weight": 20 },
      { "size": 512,  "weight": 25 },
      { "size": 1024, "weight": 30 },
      { "size": 1280, "weight": 25 }
    ],
    "filler_mode": "structured"
  },
  "timing": {
    "min_iat_ms": 0,
    "max_iat_ms": 12
  }
}
```

### Поля и строгие правила валидации
| Поле | Тип | Ограничения |
| :--- | :--- | :--- |
| `version` | `int` | Строго `1` |
| `name` | `string` | Непустое, `1..64` символов |
| `mode` | `string` | Одно из: `http3-cdn`, `webrtc-media`, `game-udp`, `custom` |
| `max_payload` | `int` | `64..16384` |
| `padding.min_frame` | `int` | `>= 32` и `<= padding.max_frame` |
| `padding.max_frame` | `int` | `<= 32768` и `>= padding.min_frame` |
| `padding.target_buckets` | `[]Bucket` | Непустой массив, у каждого `size` в `[min_frame, max_frame]`, `weight > 0`, сумма весов `> 0` |
| `padding.filler_mode` | `string` | `random` (высокая энтропия) или `structured` (пониженная, HTTP/WebRTC-подобная энтропия) |
| `timing.min_iat_ms` | `int` | `>= 0` |
| `timing.max_iat_ms` | `int` | `>= min_iat_ms` и `<= 5000` |

### Защита парсера JSON
- Ограничение размера читаемого файла/буфера (`MaxMimicJSONBytes = 64 KiB`).
- `DisallowUnknownFields()` — мусорные/лишние поля отклоняются явно.
- Проверка отсутствия trailing garbage после закрывающей `}`.
- При любом мусоре, обрезанном JSON, отрицательных/нулевых весах или переполнении лимитов — возвращается понятная ошибка без паники.

---

## 5. Фрейминг данных в `0.1`

Каждый фрейм после успешного handshake кодируется так:

```
[FrameLen    : 2 bytes, uint16 big-endian, общий размер тела <= max_frame]
[FrameType   : 1 byte]   // 0x01 = DATA, 0x02 = PAD, 0x03 = CLOSE
[PayloadLen  : 2 bytes, uint16 big-endian, <= FrameLen - 3]
[Payload     : PayloadLen bytes]
[Padding     : (FrameLen - 3 - PayloadLen) bytes — заполняется по filler_mode]
```

> В `0.1` фреймер фокусируется на проверяемой геометрии длин и энтропии. Боевая интеграция с `tls.Conn` / `quic.Conn` и AEAD-шифрованием полезной нагрузки (ChaCha20-Poly1305) остаётся базовым требованием для `0.2` (ниже зафиксировано в интерфейсах и плане версий).

### Поведение при `6–16 KB cut` и зависании
- Все операции чтения/записи на клиенте и сервере выполняются с **deadline (`IOTimeout`)**.
- Если после передачи N килобайт (например, `6 KB` или `16 KB`) удалённая сторона перестаёт слать байты (молчаливый `drop` / freeze), клиент не висит вечно, а гарантированно завершает попытку с ошибкой `ErrStreamStalled` / timeout.
- Если соединение обрывается посреди фрейма — возвращается `io.ErrUnexpectedEOF` / `ErrTruncatedFrame` без паники и без утечки горутин.

---

## 6. Интерфейсы расширений (`0.2+`)

Зафиксированы в `core/protocol/hynext/interfaces.go`:

1. **`ProtocolHopper`** — переключение активного `.mimic`-профиля/режима внутри живущей сессии по времени или объёму байт без разрыва пользовательских потоков.
2. **`CongestionController`** — адаптивный human-like контроль перегрузки (замена голому `Brutal`): принимает обратную связь `OnAck(bytes, rtt)` / `OnLoss(bytes)` и возвращает `SendRateBps()` и `PacingDelay()`.
3. **`TransportMux`** — мультитранспортная сессия (`UDP` ↔ `TCP`) с общим `SessionID` и буфером переупорядочивания.
4. **`PacketDesync`** — преобразование первых пакетов (`ClientHello` / `QUIC Initial`): split, disorder, fake-инъекция для обхода парсера `EcoFilter`.

---

## 7. Требования к тестированию и самопроверке

Прототип `0.1` обязан проходить:
1. **Передача данных:** `1 КБ`, `6 КБ`, `16 КБ`, `32 КБ`, `64 КБ` (с побайтовой сверкой SHA-256).
2. **Враждебные входы на handshake:** пустое соединение, обрезанный конверт, случайный мусор, неверный `PSK`, устаревший `timestamp`, **replay** одного и того же `SessionNonce`, одновременные конкурентные попытки. Во всех случаях — **уход в decoy**, ни одного `401`/`407`/`502`/`RST`.
3. **Имитация ТСПУ `6–16 KB cut` / freeze:**
   - жёсткий обрыв (`close`) после `6 КБ` и `16 КБ`;
   - молчаливое зависание (stop reading/writing without closing) после `6 КБ` и `16 КБ` — клиент обязан выйти по deadline без утечки горутин.
4. **Враждебный парсинг `.mimic`:** мусор вместо JSON, обрезанный JSON, неизвестные поля, гигантский файл, нулевой/отрицательный `weight`, `min_frame > max_frame`, некорректный `mode`, trailing garbage.
5. **Статистические тесты:**
   - проверка попадания длин генерируемых фреймов строго в `[min_frame, max_frame]` и покрытия `target_buckets`;
   - сравнение энтропии Шеннона: `structured` обязан иметь заметно меньшую энтропию, чем `random` (борьба с «белым шумом» `salamander`).
6. **Гонки:** запуск `go test -race` на пакете (при наличии C-компилятора в окружении).

---

## 8. Дорожная карта

- **`0.1` (текущая ветка `feat/hynext-0.1`):** спека, Zero-Signature Handshake + decoy, `.mimic` JSON, фреймер, сервер + тестовый клиент, интерфейсы, враждебные и статистические тесты.
- **`0.2`:** боевой AEAD (ChaCha20-Poly1305) / TLS 1.3 поверх QUIC/TCP, `ProtocolHopper`, `Adaptive CC`, автоподбор `.mimic` из реальных pcap-метаданных.
- **`0.3`:** `Seamless UDP↔TCP` (`TransportMux`), `PacketDesync` (`fake`/`split`/`QUIC Initial`), интеграция в панель `2s-ui` (`service/`, `sub/`, `frontend/`).
