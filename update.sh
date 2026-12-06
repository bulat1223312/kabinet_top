#!/usr/bin/env bash
# Кабинет: подтягивает сайт из GitHub. Запускается таймером каждые 2 минуты.
# Перед перезапуском проверяет новый сервер; если он не запускается — возвращает прошлую версию.
set -uo pipefail
SITE=/opt/kabinet/site
cd "$SITE" || exit 0
old=$(git rev-parse HEAD 2>/dev/null) || exit 0
timeout 90 git fetch -q origin 2>/dev/null || exit 0
br=$(git rev-parse --abbrev-ref origin/HEAD 2>/dev/null || true)
[ -n "$br" ] && [ "$br" != "origin/HEAD" ] || br=origin/$(git rev-parse --abbrev-ref HEAD)
new=$(git rev-parse "$br" 2>/dev/null) || exit 0
[ "$old" = "$new" ] && exit 0
BAD=/var/lib/kabinet/.bad-update; [ -f "$BAD" ] && [ "$(cat "$BAD")" = "$new" ] && exit 0  # эту версию уже пробовали — она сломана
git reset -q --hard "$new" || exit 0
chmod -R a+rX "$SITE"
changed=$(git diff --name-only "$old" "$new" 2>/dev/null || echo kabinet.js)
restarted=0; JS=server/kabinet.js; [ -f "$JS" ] || JS=kabinet.js
rollback() { echo "$new" > "$BAD" 2>/dev/null; logger -t kabinet "ОБНОВЛЕНИЕ ${new:0:7} ОТМЕНЕНО: $1 — возвращаю ${old:0:7}"; git reset -q --hard "$old"; chmod -R a+rX "$SITE"; [ "$restarted" = 1 ] && systemctl restart kabinet; exit 1; }
# сайт целиком в одном файле: битый или недокачанный index.html не выкладываем
if printf '%s\n' "$changed" | grep -qx 'index.html'; then
  [ "$(stat -c %s index.html 2>/dev/null || echo 0)" -gt 100000 ] && tail -c 200 index.html | grep -q '</html>' || rollback "index.html повреждён"
fi
if printf '%s\n' "$changed" | grep -Eq '^(server/)?kabinet\.js$'; then
  node --check "$JS" 2>/dev/null || rollback "ошибка в kabinet.js"
  systemctl restart kabinet; restarted=1
  okh=0; for i in $(seq 1 20); do sleep 1; curl -fsS --max-time 3 http://127.0.0.1:8080/api/health >/dev/null 2>&1 && { okh=1; break; }; done
  [ "$okh" = 1 ] || rollback "сервер не запустился"
fi
for f in server/kabinet-cli.sh kabinet-cli.sh; do
  if printf '%s\n' "$changed" | grep -qx "$f"; then install -m 0755 "$f" /usr/local/bin/kabinet; fi
done
# сам этот скрипт тоже обновляется
for f in server/update.sh update.sh; do
  if printf '%s\n' "$changed" | grep -qx "$f"; then install -m 0755 "$f" /usr/local/sbin/kabinet-update; fi
done
logger -t kabinet "сайт обновлён до ${new:0:7}"
