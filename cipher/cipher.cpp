#include <iostream>
#include <fstream>
#include <string>
#include <unistd.h>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>

using namespace std;
using namespace CryptoPP;

int main() {
    using byte = CryptoPP::byte;
    int mode;
    string inFile, outFile;

    cout << "  ШИФРОВАНИЕ ФАЙЛОВ" << endl;
    cout << "Доступные режимы работы:" << endl;
    cout << "  [1] Зашифровать файл" << endl;
    cout << "  [2] Расшифровать файл" << endl;

    while (true) {
        cout << "Выберите режим (1 или 2): ";
        if (!(cin >> mode)) {
            cerr << "[ОШИБКА] Ожидалось число 1 или 2" << endl;
            return 1;
        }
        if (mode == 1 || mode == 2) break;
        cerr << "[ОШИБКА] Неверный режим, введите 1 или 2" << endl;
    }

    cout << "Исходный файл: ";
    cin >> inFile;
    cout << "Файл для записи результата: ";
    cin >> outFile;

    ifstream check(inFile, ios::binary);
    if (!check) {
        cerr << "[ОШИБКА] Не удалось открыть исходный файл: " << inFile << endl;
        return 1;
    }
    check.close();

    char* passPtr = getpass("Пароль для формирования ключа: ");
    if (!passPtr) {
        cerr << "[ОШИБКА] Не удалось прочитать пароль" << endl;
        return 1;
    }
    string password(passPtr);

    try {
        AutoSeededRandomPool prng;
        byte salt[16];
        byte key[AES::MAX_KEYLENGTH];
        byte iv[AES::BLOCKSIZE];

        if (mode == 1) {
            prng.GenerateBlock(salt, sizeof(salt));
            prng.GenerateBlock(iv, sizeof(iv));

            PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
            pbkdf.DeriveKey(key, sizeof(key), 0,
                (const byte*)password.data(), password.size(),
                salt, sizeof(salt), 100000);

            CBC_Mode<AES>::Encryption encr;
            encr.SetKeyWithIV(key, sizeof(key), iv);

            ifstream in(inFile, ios::binary);
            string plainText((istreambuf_iterator<char>(in)),
                             istreambuf_iterator<char>());
            in.close();

            string cipherText;
            StringSource(plainText, true,
                new StreamTransformationFilter(encr,
                    new StringSink(cipherText)));

            ofstream out(outFile, ios::binary);
            out.write((char*)salt, sizeof(salt));
            out.write((char*)iv, sizeof(iv));
            out.write(cipherText.data(), cipherText.size());
            out.close();

            cout << "[OK] Файл успешно зашифрован: " << inFile << " -> " << outFile << endl;

        } else {
            ifstream in(inFile, ios::binary);
            in.read((char*)salt, sizeof(salt));
            in.read((char*)iv, sizeof(iv));

            string cipherText((istreambuf_iterator<char>(in)),
                             istreambuf_iterator<char>());
            in.close();

            PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
            pbkdf.DeriveKey(key, sizeof(key), 0,
                (const byte*)password.data(), password.size(),
                salt, sizeof(salt), 100000);

            CBC_Mode<AES>::Decryption decr;
            decr.SetKeyWithIV(key, sizeof(key), iv);

            string plainText;
            StringSource(cipherText, true,
                new StreamTransformationFilter(decr,
                    new StringSink(plainText)));

            ofstream out(outFile, ios::binary);
            out.write(plainText.data(), plainText.size());
            out.close();

            cout << "[OK] Файл успешно расшифрован: " << inFile << " -> " << outFile << endl;
        }

    } catch (const Exception& e) {
        cerr << "[ОШИБКА] Crypto++: " << e.what() << endl;
        return 1;
    }

    return 0;
}
