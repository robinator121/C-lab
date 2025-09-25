#include <iostream>
#include <cstdlib>
#include <ctime>
#include <string>
#include <fstream>
#include <cctype>
using namespace std;

struct Protect {
    int key1, key2, key3;

    Protect() {
        key1 = rand() % 128;
        key2 = (rand() % 5) + 1;   // avoid 0
        key3 = rand() % 256;
    }
    Protect(int k1, int k2, int k3) {
        key1 = k1;
        key2 = k2;
        key3 = k3;
    }

    string encrypt(const string &input) {
        string out;
        for (char c : input) {
            unsigned char x = c;
            unsigned char y = ((x ^ key1) * key2 + key3) % 256;
            out.push_back((char)y);
        }
        // add junk at end
        for (int i = 0; i < 5; i++) {
            out.push_back((char)(rand() % 26 + 65));
        }
        return out;
    }

    string decrypt(const string &input) {
        string out;
        int n = input.size() - 5; // ignore junk
        for (int i = 0; i < n; i++) {
            unsigned char y = input[i];
            int temp = (y - key3 + 256) % 256;
            unsigned char x = (temp / key2) ^ key1;
            out.push_back((char)x);
        }
        return out;
    }
};

// helper: read file contents into string
string readFile(const string &path) {
    ifstream file(path, ios::binary);
    return string((istreambuf_iterator<char>(file)),
                  istreambuf_iterator<char>());
}

// helper: write string to file
void writeFile(const string &path, const string &data) {
    ofstream file(path, ios::binary);
    file.write(data.c_str(), data.size());
}

int main(int argc, char *argv[]) {
    srand(time(NULL));

    if (argc < 3) {
        cerr << "Usage:\n";
        cerr << "  Encrypt text: " << argv[0] << " e \"your text\"\n";
        cerr << "  Encrypt file: " << argv[0] << " e file.txt\n";
        cerr << "  Decrypt file: " << argv[0] << " d key1 key2 key3 file.enc\n";
        return 1;
    }

    char mode = tolower(argv[1][0]);

    if (mode == 'e') {
        Protect prot;
        string input;

        // Check if second arg is a file or just text
        ifstream f(argv[2]);
        if (f.good()) {
            input = readFile(argv[2]);  // treat as file
        } else {
            input = argv[2];  // treat as literal text
        }

        string enc = prot.encrypt(input);
        writeFile("encrypted.txt", enc);

        cout << "Encrypted -> encrypted.txt\n";
        cout << "Your keys:\n";
        cout << "Key1: " << prot.key1 << "\n";
        cout << "Key2: " << prot.key2 << "\n";
        cout << "Key3: " << prot.key3 << "\n";
    }
    else if (mode == 'd') {
        if (argc < 6) {
            cerr << "Decrypt requires: d key1 key2 key3 file\n";
            return 1;
        }

        int k1 = stoi(argv[2]);
        int k2 = stoi(argv[3]);
        int k3 = stoi(argv[4]);
        string path = argv[5];

        string enc = readFile(path);
        Protect prot(k1, k2, k3);
        string dec = prot.decrypt(enc);

        writeFile("decrypted.txt", dec);
        cout << "Decrypted -> decrypted.txt\n";
    }
    else {
        cerr << "Invalid mode. Use 'e' for encrypt or 'd' for decrypt.\n";
    }
}
