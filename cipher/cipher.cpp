#include <iostream>
#include <fstream>
#include <string>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>

using namespace std;
using namespace CryptoPP;

int main() {
    int mode;
    string inFile, outFile, password;
    
    cout << "Программа шифрования" << endl;
    cout << "Режим работы (1 - зашифрование, 2 - расшифрование): ";
    cin >> mode;
    cout << "Имя файла с исходными данными: ";
    cin >> inFile;
    cout << "Имя файла для записи результата: ";
    cin >> outFile;
    cout << "Пароль для формирования ключа: ";
    cin >> password;
    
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
            
            cout << "Файл успешно зашифрован!" << endl;
            
        } else if (mode == 2) {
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
            
            cout << "Файл успешно расшифрован!" << endl;
            
        } else {
            cerr << "Неверный режим работы!" << endl;
            return 1;
        }
        
    } catch (const Exception& e) {
        cerr << "Ошибка Crypto++: " << e.what() << endl;
        return 1;
    }
    
    return 0;
}
