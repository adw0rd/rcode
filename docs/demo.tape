# Запись с локальным сервером: python3 scripts/record-demo.py --local-port 18091
# Сценарий подтверждает запись двух файлов и один запуск pytest в песочнице.
Output demo.gif
Require rcode
Require python

Set Shell "bash"
Set Width 1480
Set Height 810
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set LineHeight 1.10
Set Theme { "name":"Ink", "background":"#101723", "foreground":"#dbe5f4", "black":"#141c2c", "red":"#ff7088", "green":"#67e8b3", "yellow":"#ffcf79", "blue":"#80baff", "magenta":"#c9a6ff", "cyan":"#145c79", "white":"#b1bfd3", "brightBlack":"#63758c", "brightRed":"#ff8e9c", "brightGreen":"#99f7c7", "brightYellow":"#fcda93", "brightBlue":"#91bdff", "brightMagenta":"#d4b8ff", "brightCyan":"#70defc", "brightWhite":"#ffffff", "cursor":"#a1ffdb", "selection":"#255264" }
Set Padding 24
Set WindowBar Colorful
Set BorderRadius 14
Set Framerate 12
Set TypingSpeed 10ms
Set CursorBlink false
Env PS1 "$ "

Hide
Type@1ms `cd "$RCODE_DEMO_PROJECT" && clear`
Enter
Sleep 300ms
Type@1ms "rcode --sandbox workspace-write --sandbox-network off --max-steps 8"
Enter
Wait+Screen@10s /Ctrl\+S отложить/
Sleep 400ms
Show
Sleep 800ms
Type "Создай main.py на FastAPI с GET /health (status=ok) и GET /greet?name=Мир (message=Привет, Мир!). Добавь ровно два коротких теста в test_main.py и запусти python -m pytest -q. Ответь одной строкой."
Sleep 800ms
Enter
Sleep 1000ms

Hide
Wait+Screen@60s /(?s)\+\+\+ b\x2fmain\.py.*› Отклонить.*Разрешить один раз/
Show
Sleep 1400ms
Right
Sleep 800ms
Enter
Sleep 350ms

Hide
Wait+Screen@60s /(?s)\+\+\+ b\x2ftest_main\.py.*› Отклонить.*Разрешить один раз/
Show
Sleep 1300ms
Right
Sleep 700ms
Enter
Sleep 350ms

Hide
Wait+Screen@60s /(?s)Команда:.{0,220}│ (cd [a-zA-Z0-9._\x2f-]+ && )?(python3? -m )?pytest -q( 2>&1)? +│.{0,320}› Отклонить +Разрешить один раз/
Show
Sleep 1000ms
Right
Sleep 800ms
Enter
Sleep 1500ms

Hide
Wait+Screen@30s /2 passed in [0-9.]+s/
Wait+Screen@30s /[0-9]+ действий/
Show
Sleep 3400ms

Hide
Type@1ms "/exit"
Enter
Sleep 400ms
