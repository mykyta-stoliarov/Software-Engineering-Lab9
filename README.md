# Лабораторна робота №9: Моделювання загроз (STRIDE), ін'єкційна вразливість та authorization code flow OAuth2

**Дисципліна:** Програмна інженерія (Software Engineering)
**Варіант 4:** мікросервісна система бронювання авіаквитків. API Gateway → BookingService →
PaymentService / SeatInventoryService / CheckInService; внутрішній пошук пасажирів за прізвищем; партнерська панель
аналітики авіакомпанії.
**Виконав:** Столяров Микита Андрійович, група МФ-51

Ендпоінти системи (аналог легенди для варіанта 4):

```
POST   /api/v1/bookings                 -- створити бронювання
GET    /api/v1/bookings/{id}            -- переглянути бронювання
PATCH  /api/v1/bookings/{id}/cancel     -- скасувати бронювання
POST   /api/v1/payments/webhook         -- callback від платіжного провайдера
POST   /admin/refund                    -- внутрішній ендпоінт повернення коштів
GET    /internal/support/passengers     -- внутрішній пошук пасажирів (служба підтримки)
```

Пасажири автентифікуються JWT (Bearer у заголовку `Authorization`), виданим Authorization Server після входу.

## Файли

| Файл | Що містить |
|---|---|
| `diagrams/dfd.mmd`, `diagrams/dfd.png` | Data Flow Diagram з трьома межами довіри |
| `diagrams/oauth_code_flow.mmd`, `diagrams/oauth_code_flow.png` | діаграма послідовності authorization code flow |
| `injection/vulnerable_app.py` | вразлива функція пошуку пасажирів (Flask) |
| `injection/fixed_app.py` | виправлена функція з параметризованим запитом |
| `tests/test_injection.py` | тести: атака працює на вразливій версії і не працює на виправленій (`pytest -v`) |

---

## Завдання 1. Threat modeling за STRIDE

### Data Flow Diagram

![DFD](diagrams/dfd.png)

**Межі довіри:** зона 1 — публічний інтернет (нічому не довіряємо), зона 2 — внутрішня мережа сервісів,
зона 3 — бази даних (доступ лише власного сервісу). Межу 1|2 перетинають стрілки F1–F5 і F11, межу 2|3 — з'єднання
сервісів зі своїми базами, F14 і F15.

| Стрілка | Звідки → куди | Що передається |
|---|---|---|
| F1 | Пасажир → API Gateway | `POST/GET/PATCH /api/v1/bookings…` + JWT |
| F2 | Партнерська панель → API Gateway | `GET /api/v1/bookings/{id}` + OAuth2 access_token |
| F3 | Пасажир → Authorization Server | логін, `/authorize` |
| F4 | Бекенд партнерської панелі → Authorization Server | `POST /token` з `client_secret` |
| F5 | Платіжний провайдер (PSP) → API Gateway | `POST /api/v1/payments/webhook` |
| F6 | API Gateway → BookingService | маршрутизований запит + claims користувача |
| F7 | API Gateway → PaymentService | webhook |
| F8 | BookingService → PaymentService | списання / повернення |
| F9 | BookingService → SeatInventoryService | розрахунок тарифу, утримання місця |
| F10 | BookingService → CheckInService | подія `booking.confirmed` |
| F11 | PaymentService → PSP | списання з картки |
| F12 | Агент підтримки → Support tool | пошук за прізвищем, `POST /admin/refund` |
| F13 | Support tool → PaymentService | запит на повернення коштів |
| F14 | Support tool → passengers DB | `SELECT` пасажирів |
| F15 | Gateway і всі сервіси → audit log | події аудиту (append-only) |

### Таблиця загроз

| Категорія | Елемент / стрілка | Загроза | Мітигація |
|---|---|---|---|
| **S** Spoofing | F5 `POST /api/v1/payments/webhook` | Зловмисник з інтернету надсилає підроблений callback «payment captured» для свого бронювання. BookingService вважає квиток оплаченим і виписує його без списання грошей | Перевірка **HMAC-підпису** тіла запиту (`X-Signature`, спільний секрет з PSP) + перевірка `timestamp` (вікно 5 хв, захист від повтору) + allowlist IP провайдера. Додатково PaymentService сам **перепитує статус у PSP за `psp_transaction_id`** перед підтвердженням |
| **S** Spoofing | F1 / F6, JWT пасажира | Підроблений JWT (`alg: none` або підібраний слабкий HS256-секрет), щоб видати себе за іншого пасажира | Gateway приймає лише **RS256**, ключі з JWKS Authorization Server, жорстко заданий список дозволених алгоритмів, перевірка `iss`, `aud`, `exp`; access token живе 10 хв |
| **S** Spoofing | F8, F9, F13 між сервісами | Скомпрометований под у внутрішній мережі видає себе за BookingService і просить PaymentService зробити повернення | **mTLS** між сервісами з ідентичністю сервісу в сертифікаті (SPIFFE ID) і allowlist «хто кого може викликати» на кожному ендпоінті |
| **T** Tampering | F1 `POST /api/v1/bookings` | Клієнт змінює в тілі запиту `total` чи `fare_class` і бронює бізнес-клас за ціною економу | BookingService **ігнорує ціну від клієнта**: тариф завжди отримується серверно від SeatInventoryService (F9) за `flight_id` + `fare_class`, сума фіксується в БД сервера |
| **T** Tampering | CheckInService, посадковий талон | Пасажир змінює дані в штрихкоді посадкового талона (клас, номер місця, ім'я) і проходить у бізнес-лаунж або на чуже місце | Посадковий талон **підписується цифровим підписом** CheckInService (поле security data формату IATA BCBP, ECDSA). Сканер на гейті перевіряє підпис і звіряє талон з онлайн-реєстрацією |
| **T** Tampering | F14 → passengers DB | SQL-ін'єкція у пошуку дописує `; UPDATE passengers SET miles_balance = …` | **Параметризовані запити** (Завдання 2) + обліковий запис БД support tool лише з правом `SELECT` на потрібні колонки |
| **R** Repudiation | F12 → F13 `POST /admin/refund` | Агент підтримки робить повернення коштів «другові», а потім заперечує, що це був він. Без журналу довести нічого неможливо | **Підписаний append-only журнал аудиту** (F15): кожен запис містить `sub` агента з SSO, час, IP, `booking_id`, суму, `request_id` і хеш попереднього запису (hash chain). Журнал зберігається у WORM-сховищі, до якого агенти не мають доступу на запис |
| **R** Repudiation | F1 `PATCH /api/v1/bookings/{id}/cancel` | Пасажир скасовує бронювання, а потім подає chargeback у банк, заявляючи, що не скасовував і не отримав повернення | Аудит дії з `sub`, `jti` токена, IP, User-Agent і часом + лист-підтвердження скасування; сирі підписані webhook-и PSP про повернення зберігаються як доказ |
| **I** Information Disclosure | F2 / F1 `GET /api/v1/bookings/{id}` | **IDOR:** перебір `id` бронювань (послідовні числа) показує чужі прізвища, паспортні дані й маршрути пасажирів | **Перевірка власника на рівні об'єкта**: `booking.passenger_id == token.sub`, інакше 404. Ідентифікатори невгадувані (`BK-7Q2M4X`, не 1, 2, 3); партнерський токен обмежено даними пасажира, який дав згоду |
| **I** Information Disclosure | F12 → F14 `/internal/support/passengers` | Через ін'єкцію або просто широкий запит агент вивантажує e-mail, телефони й номери паспортів усіх пасажирів | Параметризація (Завдання 2), **мінімізація полів** (номер паспорта маскується `****7788`), обов'язкові фільтри, ліміт на кількість рядків, алерт на масові вивантаження |
| **D** Denial of Service | F1 → F9 `POST /api/v1/bookings` | **Seat spinning:** бот створює тисячі бронювань `PENDING_PAYMENT`, і SeatInventoryService утримує всі місця рейсу, тож реальні пасажири бачать «немає місць» | Ліміт **утримань на акаунт, картку й пристрій** (наприклад, не більше 3 неоплачених бронювань), короткий TTL утримання (15 хв), **rate limiting** на Gateway (token bucket за IP і `sub`), CAPTCHA при аномаліях |
| **D** Denial of Service | F8 BookingService → PaymentService | Зовнішній PSP повільно відповідає, потоки BookingService зависають і бронювання стає недоступним (див. лаб. 7) | Таймаути, **circuit breaker** на виклик PaymentService, асинхронна обробка платежу через чергу (лаб. 7), bulkhead (окремий пул з'єднань) |
| **E** Elevation of Privilege | F1 → Gateway → `POST /admin/refund` | Ендпоінт повернення коштів доступний через публічний Gateway і перевіряє лише, що токен валідний. Будь-який пасажир повертає собі гроші за будь-яке бронювання | `/admin/*` **не маршрутизується** з публічного Gateway (лише внутрішній ingress через VPN). **Перевірка ролі** `refund_agent` у claims на самому PaymentService (не лише на Gateway), правило «чотирьох очей» для сум понад поріг |
| **E** Elevation of Privilege | F2 партнерський токен | Партнерська панель з токеном `scope=bookings:read` викликає `PATCH …/cancel` чи `POST /api/v1/bookings` від імені пасажира | **Перевірка scope на кожному ендпоінті**: `cancel` вимагає `bookings:write`, якого партнерам не видають. Allowlist полів у `PATCH` (захист від mass assignment `status`, `fare_class`) |

### Чому кожна загроза належить саме своїй категорії

* **Spoofing** — порушення **автентичності**: хтось **видає себе** за іншого суб'єкта (PSP, пасажира, сервіс). Дані
  можуть бути коректні, але джерело — фальшиве. Тому захист завжди підтверджує особу: підпис, ключ, сертифікат.
* **Tampering** — порушення **цілісності**: суб'єкт може бути справжнім, але **змінює дані**, яким система
  довіряє (ціна в тілі запиту, штрихкод, рядок у БД). Захист — серверне джерело істини, підпис даних, параметризація.
* **Repudiation** — неможливість **довести, хто зробив дію**. Сама дія могла бути дозволеною (агент має право
  на повернення), але без незмінного журналу автор може її заперечувати. Захист — журнал, який не можна змінити заднім числом.
* **Information Disclosure** — порушення **конфіденційності**: дані бачить той, кому не належить. Не змінюються ні
  дані, ні особа — лише читається чуже. Захист — авторизація на рівні об'єкта й мінімізація даних.
* **Denial of Service** — порушення **доступності**: шкода не в крадіжці, а в тому, що законні користувачі не
  можуть купити квиток. Seat spinning — DoS саме бізнес-ресурсу (місць), а не CPU.
* **Elevation of Privilege** — порушення **авторизації**: автентифікований користувач (справжній, з валідним
  токеном) виконує дію, яка належить вищій ролі чи ширшому scope.

---

## Завдання 2. Ін'єкція: знайти і виправити

Вразлива функція для варіанта 4 (`injection/vulnerable_app.py`):

```python
13  @app.route("/internal/support/passengers")
14  def search_passengers():
15      last_name = request.args.get("last_name")
16      query = f"SELECT id, email, phone, miles_balance FROM passengers " \
17              f"WHERE last_name = '{last_name}'"          # <-- INJECTION
18      rows = db.execute(query).fetchall()
19      return jsonify(rows)
```

**Де ін'єкція:** у **рядку 17**. Значення `last_name` з URL f-рядок вставляє безпосередньо в текст SQL між
лапками. Рядок 18 лише виконує вже «зламаний» текст: вхідні дані стали частиною коду запиту.

**Шкідливе значення, що повертає ВСІХ пасажирів:**

```
' OR '1'='1
```

Запит перетворюється на `… WHERE last_name = '' OR '1'='1'`. Умова `'1'='1'` істинна для кожного рядка, тож
повертається вся таблиця. Перевірено тестом:

```
GET /internal/support/passengers?last_name=' OR '1'='1
vulnerable: 200 [[1, 'olena.koval@example.com', '+380671112233', 1200], [2, 'taras.sh@example.com', '+380501234567', 300], [3, 'iryna.b@example.com', '+380631112200', 4500], [4, 'sean.obrien@example.com', '+353861234567', 0]]
fixed:      200 []
```

**Виправлена функція** (`injection/fixed_app.py`):

```python
QUERY = "SELECT id, email, phone, miles_balance FROM passengers WHERE last_name = ?"

@app.route("/internal/support/passengers")
def search_passengers():
    last_name = request.args.get("last_name")
    if not last_name or len(last_name) > 100:
        abort(400)                                     # input validation (not the injection defence)
    rows = db.execute(QUERY, (last_name,)).fetchall()  # SQL text and data are sent separately
    return jsonify(rows)
```

У PostgreSQL з psycopg2 це `cur.execute("… WHERE last_name = %s", (last_name,))`. Синтаксис інший, принцип той самий.

**Чому параметризація унеможливлює ін'єкцію на рівні механізму.** Текст запиту з плейсхолдером `?` / `%s`
передається в СУБД і **розбирається (парситься) окремо від даних**, тож структура запиту фіксується до того, як
значення `last_name` взагалі потрапляє в обробку. Значення потім передається як типізований параметр і
порівнюється з колонкою лише **як рядкова константа**: навіть `' OR '1'='1` — це просто дивне прізвище, а не
оператор SQL. Тому на виправленій версії той самий payload повертає порожній список, а прізвище `O'Brien`, на якому
вразлива версія падала з помилкою 500, шукається коректно.

**Чому фільтрація підрядків недостатня.** Чорний список (видалити лапки, слово `OR`) намагається вгадати всі
способи записати атаку. Він ламається на іншому контексті (числове поле `miles_balance = 0 OR 1=1` не потребує
лапок), інших операторах (`||`, `UNION`, коментарі `--`, інший регістр і кодування) і водночас псує чесні дані
(`O'Brien`). Тест `test_quote_filter_is_not_a_defence` показує, що «фільтр лапок» нічого не змінює в числовому
контексті.

Результат тестів (`pytest -v`):

```
collecting ... collected 5 items

tests/test_injection.py::test_normal_search_works_in_both PASSED         [ 20%]
tests/test_injection.py::test_payload_dumps_all_passengers_in_vulnerable_version PASSED [ 40%]
tests/test_injection.py::test_payload_returns_nothing_in_fixed_version PASSED [ 60%]
tests/test_injection.py::test_name_with_apostrophe_works_only_in_fixed_version PASSED [ 80%]
tests/test_injection.py::test_quote_filter_is_not_a_defence PASSED       [100%]

============================== 5 passed in 0.22s ===============================
```

---

## Завдання 3. Authorization Code Flow для API бронювань

Партнерська панель аналітики (Client) отримує доступ до `GET /api/v1/bookings/{id}` від імені конкретного пасажира
(Resource Owner), не бачачи його пароля. Додатково використано PKCE (`code_challenge` / `code_verifier`), як
рекомендує OAuth 2.1 навіть для конфіденційних клієнтів.

![Authorization code flow](diagrams/oauth_code_flow.png)

| # | Звідки → куди | Що відбувається |
|---|---|---|
| 1 | Браузер пасажира → бекенд Client | пасажир натискає «Підключити акаунт SkyBazaar» |
| 2 | Client → браузер | `302` на `https://auth.skybazaar.example/authorize?response_type=code&client_id=partner-analytics&redirect_uri=https://panel.partner.example/callback&scope=bookings:read&state=xyz&code_challenge=…&code_challenge_method=S256` |
| 3 | Браузер → Authorization Server | `GET /authorize?…` (браузер виконує редірект) |
| 4 | Authorization Server → браузер | сторінка входу SkyBazaar: пароль вводиться **лише тут**, а не на сайті партнера |
| 5 | Браузер → Authorization Server | логін, пароль, MFA |
| 6 | Authorization Server → браузер | екран згоди «partner-analytics хоче читати ваші бронювання» |
| 7 | Браузер → Authorization Server | «Дозволити» |
| 8 | Authorization Server → браузер | `302` на `redirect_uri?code=SplxlOBe&state=xyz` (одноразовий код, живе ~60 с) |
| 9 | Браузер → бекенд Client | `GET /callback?code=…&state=xyz`; Client перевіряє, що `state` збігається з виданим (захист від CSRF) |
| **10** | **Бекенд Client → Authorization Server** | **`POST /token`**: `grant_type=authorization_code`, `code`, `redirect_uri`, `code_verifier`, **`client_id` + `client_secret`** (HTTP Basic, TLS). **Тут у обмін вступає `client_secret`** |
| 11 | Authorization Server → бекенд Client | `200 {access_token (JWT, 10 хв), refresh_token, scope: "bookings:read"}` |
| 12 | Бекенд Client → BookingService (Resource Server) | `GET /api/v1/bookings/BK-7Q2M4X`, `Authorization: Bearer <access_token>` |
| 13 | BookingService | перевірка токена (нижче) |
| 14 | BookingService → бекенд Client | `200` JSON бронювання, або `401` / `403` / `404` |
| 15 | Бекенд Client → браузер | сторінка аналітики |

**Чому `client_secret` передається лише між бекендом Client-а і Authorization Server.** Усе, що йде через браузер
(URL редіректів, параметри, історія, логи проксі, розширення браузера), бачить користувач, а потенційно й
шкідливий код на сторінці. Секрет, переданий так, перестав би бути секретом, і будь-хто міг би обмінювати
перехоплені коди на токени від імені партнера. Тому браузер переносить лише одноразовий `code`, який без
`client_secret` і `code_verifier` марний, а сам обмін (крок 10) відбувається прямим TLS-з'єднанням
«сервер — сервер», де Authorization Server автентифікує саме бекенд партнера.

**Що Resource Server перевіряє над access_token перед поверненням даних:**

1. **Автентифікація токена** (чи справжній токен і чи для нас): підпис RS256 ключем із JWKS Authorization Server,
   `iss` = наш Authorization Server, `aud` = `skybazaar-bookings-api`, `exp` / `nbf` не прострочені, токен не
   відкликаний (для чутливих операцій — introspection).
2. **Авторизація** (чи **цьому** токену можна **цю** дію над **цим** об'єктом):
   * `scope` містить `bookings:read` для `GET`. `cancel` з таким токеном повертає `403 insufficient_scope`;
   * **перевірка власника**: `booking.passenger_id == token.sub`. Пасажир дав згоду лише на **свої** бронювання,
     тож запит партнера до `BK-…` іншого пасажира повертає `404`, навіть якщо токен валідний;
   * `client_id` у токені (`azp`) — активний партнер, договір з яким не призупинено.

Валідний підпис лише доводить, **хто** пред'явив токен (автентифікація). Без пунктів з другого блоку валідний
токен будь-якого пасажира відкривав би будь-яке бронювання, тобто саме той IDOR із Завдання 1.

---

## AI Usage

| Інструмент | Промпти та для чого використано |
|---|---|
| Claude (Anthropic) | 1. Надіслано файл завдання `Lab_09_Threat_Modeling_Task.pdf` (варіант 4). ШІ побудував DFD з межами довіри, таблицю загроз STRIDE з мітигаціями, адаптував код пошуку пасажирів, написав вразливу й виправлену версії з тестами, діаграму authorization code flow, цей README і чернетку звіту. |
