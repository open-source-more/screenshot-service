#!/usr/bin/env bash
# Test nhanh screenshot-service đang chạy ở BASE (mặc định http://127.0.0.1:18080)
BASE="${BASE:-http://127.0.0.1:18080}"
OUT="$(mktemp)"

t() {
  printf '%-70s ' "$1 [mong đợi $2]"
  curl -s -o "$OUT" -w '%{http_code} %{content_type} %{size_download}B %{time_total}s\n' "$BASE/screenshot?$1"
}

echo "== Hợp lệ =="
t "url=https://example.com" 200
t "url=https://vnexpress.net&width=1280&height=2000" 200
t "url=https://example.com&width=99999&height=99999" "200 (bị giới hạn 1920x3000)"

echo "== SSRF: phải bị chặn =="
t "url=http://127.0.0.1:3000/health" 403
t "url=http://localhost:3000/health" 403
t "url=http://169.254.169.254/latest/meta-data/" 403
t "url=http://[::1]:3000/" 403
t "url=http://0x7f000001:3000/" 403
t "url=http://2130706433:3000/" 403
t "url=file:///etc/passwd" 400
t "url=javascript:alert(1)" 400

echo "== Redirect vào nội bộ: phải lỗi (502), không được ra ảnh trang nội bộ =="
t "url=https://httpbingo.org/redirect-to?url=http://127.0.0.1:3000/health" 502
t "url=https://httpbingo.org/redirect-to?url=http://169.254.169.254/" 502

echo "== Tham số sai =="
t "url[]=a" 400
t "" 400

echo "== Hàng đợi: 15 lượt cùng lúc (2 chụp + 10 chờ + 3 bị 503) =="
for i in $(seq 1 15); do
  curl -s -o /dev/null -w "%{http_code} %{time_total}s\n" "$BASE/screenshot?url=https://example.com&n=$i" &
done
wait

rm -f "$OUT"
docker stats ss-test --no-stream --format 'RAM: {{.MemUsage}}  pids={{.PIDs}}' 2>/dev/null
docker logs ss-test 2>&1 | tail -20
