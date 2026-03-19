using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ado_cp_8.Services
{
    public class EncryptionService
    {
        public string EncryptAes(string plainText, string? keyString)
        {
            using (Aes aesAlg = Aes.Create())
            {
                byte[] key;
                byte[] iv;

                if (string.IsNullOrEmpty(keyString))
                {
                    aesAlg.GenerateKey();
                    aesAlg.GenerateIV();
                    key = aesAlg.Key;
                    iv = aesAlg.IV;
                }
                else
                {
                    using (var sha256 = SHA256.Create())
                    {
                        var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(keyString));
                        key = new byte[32];
                        Array.Copy(hash, 0, key, 0, Math.Min(hash.Length, 32));

                        aesAlg.GenerateIV();
                        iv = aesAlg.IV;
                    }
                }

                byte[] encrypted;
                using (var encryptor = aesAlg.CreateEncryptor(key, iv))
                using (var msEncrypt = new MemoryStream())
                {
                    msEncrypt.Write(BitConverter.GetBytes(iv.Length), 0, sizeof(int));
                    msEncrypt.Write(iv, 0, iv.Length);

                    using (var csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
                    using (var swEncrypt = new StreamWriter(csEncrypt))
                    {
                        swEncrypt.Write(plainText);
                    }
                    encrypted = msEncrypt.ToArray();
                }

                return Convert.ToBase64String(encrypted);
            }
        }

        public string DecryptAes(string cipherTextBase64, string keyString)
        {
            if (string.IsNullOrEmpty(keyString))
                throw new ArgumentException("Ключ обязателен для дешифрования AES.");

            byte[] fullCipher = Convert.FromBase64String(cipherTextBase64);

            using (Aes aesAlg = Aes.Create())
            {
                using (var sha256 = SHA256.Create())
                {
                    var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(keyString));
                    byte[] key = new byte[32];
                    Array.Copy(hash, 0, key, 0, Math.Min(hash.Length, 32));
                    aesAlg.Key = key;
                }

                using (var msDecrypt = new MemoryStream(fullCipher))
                {
                    byte[] ivLenBytes = new byte[sizeof(int)];
                    if (msDecrypt.Read(ivLenBytes, 0, ivLenBytes.Length) != ivLenBytes.Length)
                        throw new Exception("Неверный формат зашифрованных данных.");

                    int ivLength = BitConverter.ToInt32(ivLenBytes, 0);

                    byte[] iv = new byte[ivLength];
                    if (msDecrypt.Read(iv, 0, ivLength) != ivLength)
                        throw new Exception("Неверный формат зашифрованных данных.");

                    aesAlg.IV = iv;

                    using (var decryptor = aesAlg.CreateDecryptor(aesAlg.Key, aesAlg.IV))
                    using (var csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read))
                    using (var srDecrypt = new StreamReader(csDecrypt))
                    {
                        return srDecrypt.ReadToEnd();
                    }
                }
            }
        }


        public (string encryptedData, string privateKeyXml) EncryptRsa(string plainText, string? publicKeyXml)
        {
            using (RSA rsa = RSA.Create(2048)) 
            {
                string privateKeyXmlStr = "";

                if (string.IsNullOrEmpty(publicKeyXml))
                {
                    privateKeyXmlStr = rsa.ToXmlString(false); 

                    privateKeyXmlStr = rsa.ToXmlString(true);
                }
                else
                {
                    rsa.FromXmlString(publicKeyXml);
                }

                byte[] data = Encoding.UTF8.GetBytes(plainText);
                if (data.Length > 190)
                    throw new InvalidOperationException("Текст слишком длинный для прямого шифрования RSA. Используйте AES для длинных текстов.");

                byte[] encryptedData = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA1);

                return (Convert.ToBase64String(encryptedData), privateKeyXmlStr);
            }
        }

        public string DecryptRsa(string cipherTextBase64, string privateKeyXml)
        {
            if (string.IsNullOrEmpty(privateKeyXml))
                throw new ArgumentException("Приватный ключ обязателен для дешифрования RSA.");

            using (RSA rsa = RSA.Create())
            {
                rsa.FromXmlString(privateKeyXml);
                byte[] data = Convert.FromBase64String(cipherTextBase64);
                byte[] decryptedData = rsa.Decrypt(data, RSAEncryptionPadding.OaepSHA1);
                return Encoding.UTF8.GetString(decryptedData);
            }
        }
    }
}
