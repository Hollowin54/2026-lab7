# Справочно-методический материал к лабораторной работе «Layer 2 Security»

## 1. Защита магистральных портов (Trunk) и DTP

### 1.1. Угрозы на магистральных портах (VLAN Hopping)
По умолчанию порты коммутаторов Cisco находятся в динамическом режиме (`dynamic auto` или `dynamic desirable`) и обмениваются кадрами **DTP (Dynamic Trunking Protocol)**, а все порты и Native VLAN привязаны к **VLAN 1**. Это создаёт два вектора атак:

| Атака | Механизм | Способ защиты |
|---|---|---|
| **Switch Spoofing** | Устройство на порту доступа имитирует коммутатор через DTP, переводит порт в транк и получает доступ к трафику всех VLAN | Жёстко задать режим (`access` / `trunk`) и отключить DTP (`nonegotiate`) |
| **Double Tagging** | Злоумышленник отправляет кадр с двумя тегами 802.1Q. Если внешний тег совпадает с **Native VLAN** транка, первый коммутатор снимает его и пересылает кадр с внутренним тегом в целевую VLAN | Вынести Native VLAN в отдельную неиспользуемую VLAN (не VLAN 1) и ограничить список разрешённых VLAN на транке |

### 1.2. Статический транк и отключение DTP

Для защиты межкоммутаторного соединения порт переводят в принудительный режим магистрали и отключают согласование DTP:

```text
Switch(config)# interface Gi0/1
Switch(config-if)# switchport mode trunk
Switch(config-if)# switchport nonegotiate
```

> **Важно**: команда `switchport nonegotiate` не принимается на порту, который находится в динамическом режиме (`dynamic auto` / `dynamic desirable`). Сначала нужно явно задать `switchport mode trunk` или `switchport mode access`, и только потом отключать DTP.

### 1.3. Native VLAN и фильтрация разрешённых VLAN

- **Native VLAN** — VLAN для нетегированного трафика на 802.1Q-транке (по умолчанию VLAN 1). В целях безопасности её переносят в отдельную служебную VLAN, к которой не подключены конечные хосты. На обоих концах транка Native VLAN должна совпадать.
- **Allowed VLAN** — белый список VLAN, трафик которых разрешено передавать через магистраль (по умолчанию разрешены все VLAN 1–4094).

```text
Switch(config)# interface Gi0/1
Switch(config-if)# switchport trunk native vlan <native_vlan_id>
Switch(config-if)# switchport trunk allowed vlan <vlan_list>
```

> **Примечание**: служебные VLAN (например, для Native или изоляции портов) создаются локально на каждом коммутаторе, если в сети не настроен VTP.

---

## 2. Изоляция неиспользуемых портов

Свободный порт, оставленный в конфигурации по умолчанию (включён, VLAN 1, `dynamic auto`), позволяет любому физически подключённому устройству попасть в сеть или попытаться поднять транк.

Стандартная практика защиты неиспользуемых портов состоит из **4 шагов**:

1. **Административно отключить порт** (`shutdown`).
2. **Создать отдельную изолированную VLAN («BlackHole»)**, которая не используется для трафика пользователей и не разрешена на транках.
3. **Перевести порты в статический режим доступа и назначить в изолированную VLAN** (`switchport mode access`, `switchport access vlan <id>`).
4. **Отключить DTP** (`switchport nonegotiate`).

Для массовой настройки используется команда `interface range`:

```text
Switch(config)# vlan 666
Switch(config-vlan)# name BlackHole
Switch(config-vlan)# exit

Switch(config)# interface range Fa0/10-24
Switch(config-if-range)# shutdown
Switch(config-if-range)# switchport mode access
Switch(config-if-range)# switchport access vlan 666
Switch(config-if-range)# switchport nonegotiate
```

> **Зачем переводить порт в `access` и BlackHole, если он и так выключен?** Это защита от человеческой ошибки: если кто-то позже выполнит `no shutdown`, порт не попадёт в рабочую VLAN и не поднимет транк.

---

## 3. Port Security (защита портов доступа)

### 3.1. Назначение и условие работы
**Port Security** ограничивает число и/или конкретные значения MAC-адресов на порту. Это защищает коммутатор от **MAC Flooding** (переполнения таблицы коммутации) и несанкционированного подключения посторонних устройств (чужих ПК, свитчей, точек доступа).

**Обязательное условие**: Port Security работает только на портах со статическим режимом (`switchport mode access` или `switchport mode trunk`). На порту в режиме `dynamic auto` команда `switchport port-security` будет отклонена.

### 3.2. Типы защищённых MAC-адресов

| Способ | Команда | Где хранится и как работает |
|---|---|---|
| **Динамический** | *(включается сам при `switchport port-security`)* | Изучается из трафика, хранится только в RAM, пропадает при перезагрузке или сбросе линка |
| **Статический** | `switchport port-security mac-address <mac>` | Задаётся вручную администратором, сразу попадает в `running-config` |
| **Sticky («липкий»)** | `switchport port-security mac-address sticky` | Первый изученный из трафика MAC автоматически дописывается в `running-config` |

> **Важно**: `sticky`-адреса попадают только в `running-config`. Чтобы они сохранились после перезагрузки коммутатора, необходимо выполнить `write` / `copy running-config startup-config`.

### 3.3. Режимы нарушения безопасности (Violation Modes)

Нарушение возникает, если при достижении лимита `maximum` на порт приходит кадр с неизвестного MAC-адреса, либо уже зарегистрированный MAC появляется на другом порту того же VLAN.

| Режим | Пакеты нарушителя | Запись в Syslog / счётчик нарушений | Состояние порта | Восстановление |
|---|---|---|---|---|
| **`protect`** | Отбрасываются | **Нет** | `up/up` | Не требуется |
| **`restrict`** | Отбрасываются | **Да** (инкремент `SecurityViolation`) | `up/up` | Не требуется |
| **`shutdown`** *(по умолчанию)* | Отбрасываются | **Да** | **`err-disabled`** (`down/down`) | Вручную: `shutdown` → `no shutdown` |

### 3.4. Общий синтаксис и особенность портов с Voice VLAN

```text
Switch(config)# interface Fa0/5
Switch(config-if)# switchport mode access
Switch(config-if)# switchport access vlan <data_vlan>
Switch(config-if)# switchport port-security maximum <N>
Switch(config-if)# switchport port-security mac-address <mac | sticky>
Switch(config-if)# switchport port-security violation <protect | restrict | shutdown>
Switch(config-if)# switchport port-security
```

**Порт с IP-телефоном и ПК**: при использовании `switchport voice vlan <voice_vlan>` через один физический порт проходят кадры как минимум двух устройств в разных VLAN — ПК (в Data VLAN) и телефона (в Voice VLAN).
- Лимит по умолчанию (`maximum 1`) приведёт к блокировке порта, поэтому необходимо разрешить **не менее 2 MAC-адресов** (на реальном оборудовании Cisco часто ставят `3`, так как до согласования Voice VLAN телефон может временно «засветить» свой MAC и в Data VLAN).
- Параметр `maximum` желательно задавать **до** активации `switchport port-security`, если устройства уже подключены и обмениваются трафиком.

---

## 4. DHCP Snooping (анализ DHCP-трафика)

### 4.1. Назначение
Протокол DHCP не проверяет подлинность сервера и клиента. Без защиты злоумышленник может:
- развернуть поддельный DHCP-сервер (**Rogue DHCP**) и подменить клиентам основной шлюз и DNS для перехвата трафика;
- отправить поток запросов с подменённых MAC-адресов и исчерпать пул адресов легитимного сервера (**DHCP Starvation**).

**DHCP Snooping** фильтрует DHCP-сообщения на уровне L2 и строит доверенную таблицу привязок (**DHCP Snooping Binding Table**: `MAC + IP + Lease + VLAN + Port`).

### 4.2. Доверенные и недоверенные порты

После включения DHCP Snooping **все порты по умолчанию становятся недоверенными (`untrusted`)**.

| Тип порта | Куда смотрит порт | Клиентские сообщения (`Discover`, `Request`, `Release`) | Серверные сообщения (`Offer`, `ACK`, `NAK`) |
|---|---|---|---|
| **Untrusted** *(по умолчанию)* | К конечным устройствам | Разрешены (контролируются по `rate limit`) | **Отбрасываются** |
| **Trusted** | К DHCP-серверу или аплинку в сторону сервера | Разрешены | **Разрешены** |

### 4.3. Принцип и порядок настройки

Для работы функции её нужно активировать **дважды**: глобально и для конкретных VLAN.

```text
! 1. Глобальное включение и выбор VLAN:
Switch(config)# ip dhcp snooping
Switch(config)# ip dhcp snooping vlan <vlan_list>

! 2. Пометка доверенного порта (в сторону DHCP-сервера):
Switch(config)# interface Gi0/1
Switch(config-if)# ip dhcp snooping trust

! 3. Ограничение частоты запросов на недоверенных портах (пакетов/сек):
Switch(config)# interface range Fa0/1-8
Switch(config-if-range)# ip dhcp snooping limit rate <pps>
```

Если скорость поступления DHCP-пакетов на недоверенном порту превышает порог `limit rate`, порт переводится в состояние `err-disabled`.

---

## 5. Защита STP: PortFast, BPDU Guard, Root Guard

На уровне L2 защита портов дополняется защитой дерева STP от несанкционированных коммутаторов и перехвата корневой роли.

| Механизм | Где применяется | Назначение и реакция | Команда |
|---|---|---|---|
| **PortFast** | Access-порты к конечным хостам | Переводит порт сразу в `Forwarding` без ожидания ~30 с | `spanning-tree portfast` |
| **BPDU Guard** | Access-порты с PortFast | При получении **любого** BPDU переводит порт в `err-disabled` (восстановление вручную) | `spanning-tree bpduguard enable` |
| **Root Bridge** | Глобально на центральном коммутаторе | Принудительно делает коммутатор **корневым мостом** для указанных VLAN (`1-4094`) | `spanning-tree vlan <range> root primary` |
| **Root Guard** | Порты в сторону периферийных коммутаторов | При получении **более выгодного** BPDU переводит порт в `root-inconsistent` (восстанавливается **автоматически**) | `spanning-tree guard root` |

> **Не путать Root Bridge и Root Port**: команда `spanning-tree vlan ... root primary` назначает **весь коммутатор корневым мостом (Root Bridge)**, а не «Root портом». На корневом коммутаторе все активные порты — назначенные (`Designated`), а `Root Port` бывает только на некорневых коммутаторах (в сторону корня).

---

## 6. Шпаргалка команд проверки

| Задача | Команда |
|---|---|
| Состояние транков, Native VLAN и разрешённые VLAN | `show interfaces trunk` |
| Полная L2-информация о порте (режим, DTP, Access/Voice/Native VLAN) | `show interfaces <intf> switchport` |
| Таблица VLAN и распределение портов | `show vlan brief` |
| Общая сводка по Port Security на всех портах | `show port-security` |
| Детали Port Security порта (режим нарушения, счётчики, лимит) | `show port-security interface <intf>` |
| Таблица изученных / статических / sticky MAC-адресов | `show port-security address` |
| Статус интерфейсов (поиск `disabled` и `err-disabled`) | `show interfaces status` |
| Параметры DHCP Snooping (VLAN, trusted-порты, rate limit) | `show ip dhcp snooping` |
| Таблица привязок DHCP Snooping | `show ip dhcp snooping binding` |
| Проверка PortFast и BPDU Guard на интерфейсе | `show spanning-tree interface <intf> detail` |
| Порты, заблокированные Root Guard (`root-inconsistent`) | `show spanning-tree inconsistentports` |

---

## 7. Типичные явления и их объяснение

1. **В `show running-config` не видно `maximum 1` и `violation shutdown`.** Значения по умолчанию не выводятся в текущую конфигурацию. Их всегда нужно проверять через `show port-security interface <intf>`.
2. **Команда `switchport nonegotiate` выдаёт ошибку.** Порт всё ещё находится в динамическом режиме (`dynamic auto` / `desirable`). Сначала переведите его в `access` или `trunk`.
3. **При включённом `sticky` таблица адресов пуста (`CurrentAddr = 0`), и в конфиге нет MAC.** Коммутатор запоминает адрес только при прохождении реального кадра с хоста (ping, ARP, DHCP). Пока устройство молчит, `sticky`-запись не создаётся.
4. **Ошибка `Found duplicate mac-address` при добавлении статического MAC.** Этот MAC-адрес уже успел изучиться портом динамически. Нужно временно отключить `port-security` на порту (или очистить динамические адреса `clear port-security dynamic`), задать статический MAC и включить защиту обратно.
5. **Нарушителя отключили от порта, но порт всё равно не работает.** Если был активен режим `shutdown` (по умолчанию), порт находится в `err-disabled` и сам не поднимется — нужно выполнить `shutdown`, затем `no shutdown`.
6. **В консоли появляются предупреждения `Native VLAN mismatch`.** На двух концах магистрали настроены разные Native VLAN; приведите их к одному номеру.

---

## 8. Частые ошибки

1. **Включили `ip dhcp snooping`, но забыли `ip dhcp snooping vlan <id>`** — фильтрация без списка VLAN фактически не работает.
2. **Забыли `ip dhcp snooping trust` на магистрали к серверу** — все порты по умолчанию `untrusted`, поэтому ответы DHCP-сервера будут блокироваться.
3. **Пытаются включить `switchport port-security` до перевода порта в `switchport mode access`** — на динамическом порту команда отклоняется.
4. **Оставили `maximum 1` на порту, куда подключены и IP-телефон, и ПК** — трафик второго устройства вызывает нарушение безопасности.
5. **Включили `BPDU Guard` или `PortFast` на межкоммутаторном транке** — первый же BPDU от соседа переведёт магистраль в `err-disabled` (при BPDU Guard) или создаст риск петли (при PortFast).
6. **Перепутали диапазон VLAN в STP (`1-4095` вместо `1-4094`)** — VLAN `4095` зарезервирована и не поддерживается в командах.
7. **Создали служебные VLAN (`Native`, `BlackHole`) только на одном коммутаторе** — без VTP они должны быть явно созданы на каждом устройстве.
8. **Не выполнили `write` после настройки и проверки** — после перезапуска теряется не только конфигурация, но и все изученные `sticky` MAC-адреса.