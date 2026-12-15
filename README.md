# CryptoProg

Практическая работа №4 по ТИМП.

## Сборка (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install g++ make libcrypto++-dev
make -C hash
make -C cipher
```

## Проверка

```bash
bash test.sh
```

Скрипт сравнивает SHA-256 с `sha256sum`, шифрует и расшифровывает файл, сравнивает его с оригиналом через `cmp`, проверяет двоичный и пустой файлы, случайность параметров, отказ при неверном пароле и повреждении файла.

Ручная проверка из корня проекта:

```bash
printf 'Hello, Crypto++!\n' > test.txt
./hash/hash test.txt
sha256sum test.txt
./cipher/cipher -e test.txt encrypted.bin DemoPass123
./cipher/cipher -d encrypted.bin decrypted.txt DemoPass123
cmp test.txt decrypted.txt && echo 'Files are identical'
sha256sum test.txt decrypted.txt
```

SHA-256 выводится в виде 64 шестнадцатеричных символов. Формат зашифрованного файла: CP01 (4 байта), соль (16), IV (16), шифртекст AES-256-CBC с дополнением PKCS#7, HMAC-SHA-256 (32). Ключи AES и HMAC выводятся из пароля с помощью PBKDF2-HMAC-SHA-256 (200000 итераций). Соль и IV генерируются случайно. HMAC проверяется перед расшифрованием.

Это учебный инструмент: пароль передаётся в аргументах командной строки (он может быть виден в истории и списке процессов). Не используйте для реальных секретов. Программа шифрования загружает файл целиком в память.

## GitHub

Репозиторий проекта: https://github.com/Supperuf/CryptoProg

```bash
git clone https://github.com/Supperuf/CryptoProg.git
cd CryptoProg
bash test.sh
```

В разделе Actions при каждом push автоматически запускается сборка и проверка.

Для скриншотов отчёта сфотографируйте страницу своего репозитория и вывод `bash test.sh` (блоки SHA-256 и AES-256-CBC).
