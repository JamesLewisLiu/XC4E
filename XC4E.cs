using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

class XmlCryptoTool {
    static byte[] TripleDESKey = {
        0x4C, 0x2E, 0x95, 0x81, 0x42, 0x0C, 0xF4, 0xF4,
        0x93, 0x12, 0x13, 0x8C, 0xCD, 0x87, 0x8D, 0x63,
        0xB1, 0xD2, 0x9A, 0x90, 0xCE, 0xF3, 0xC0, 0x0B
    };
    static byte[] TripleDESIV = {
        0x61, 0x53, 0x00, 0x3E, 0x34, 0x33, 0x89, 0x49
    };

    static void Decrypt(string inputPath, string outputPath) {
        XmlDocument doc = new XmlDocument();
        doc.Load(inputPath);
        EncryptedXml exml = new EncryptedXml(doc);
        TripleDESCryptoServiceProvider alg = new TripleDESCryptoServiceProvider();
        alg.Key = TripleDESKey;
        exml.AddKeyNameMapping("tDESkey", alg);
        exml.DecryptDocument();
        
        // Create a new document with proper declaration
        XmlDocument outDoc = new XmlDocument();
        XmlDeclaration decl = outDoc.CreateXmlDeclaration("1.0", "SHIFT_JIS", null);
        outDoc.AppendChild(decl);
        XmlNode imported = outDoc.ImportNode(doc.DocumentElement, true);
        outDoc.AppendChild(imported);
        
        using (var writer = new StreamWriter(outputPath, false, System.Text.Encoding.GetEncoding("shift_jis"))) {
            outDoc.Save(writer);
        }
    }

    static void Encrypt(string inputPath, string outputPath) {
        XmlDocument doc = new XmlDocument();
        doc.Load(inputPath);
        
        // Remove XML declaration before encrypting
        if (doc.FirstChild is XmlDeclaration) {
            doc.RemoveChild(doc.FirstChild);
        }
        
        EncryptedXml exml = new EncryptedXml();
        RijndaelManaged aes = new RijndaelManaged();
        aes.KeySize = 256;
        TripleDESCryptoServiceProvider tdes = new TripleDESCryptoServiceProvider();
        tdes.Key = TripleDESKey;
        tdes.IV = TripleDESIV;
        
        byte[] encryptedElement = exml.EncryptData(doc.DocumentElement, aes, false);
        EncryptedData ed = new EncryptedData();
        ed.Type = "http://www.w3.org/2001/04/xmlenc#Element";
        ed.EncryptionMethod = new EncryptionMethod("http://www.w3.org/2001/04/xmlenc#aes256-cbc");
        
        // Encrypt the AES key with TripleDES
        byte[] encryptedKey = EncryptedXml.EncryptKey(aes.Key, tdes);
        EncryptedKey ek = new EncryptedKey();
        ek.CipherData = new CipherData(encryptedKey);
        ek.EncryptionMethod = new EncryptionMethod("http://www.w3.org/2001/04/xmlenc#tripledes-cbc");
        
        KeyInfoName kin = new KeyInfoName();
        kin.Value = "tDESkey";
        ek.KeyInfo = new KeyInfo();
        ek.KeyInfo.AddClause(kin);
        
        ed.KeyInfo = new KeyInfo();
        ed.KeyInfo.AddClause(new KeyInfoEncryptedKey(ek));
        ed.CipherData = new CipherData(encryptedElement);
        
        EncryptedXml.ReplaceElement(doc.DocumentElement, ed, false);
        
        // Add XML declaration
        XmlDocument outDoc = new XmlDocument();
        XmlDeclaration decl = outDoc.CreateXmlDeclaration("1.0", "SHIFT_JIS", null);
        outDoc.AppendChild(decl);
        XmlNode imported = outDoc.ImportNode(doc.DocumentElement, true);
        outDoc.AppendChild(imported);
        
        using (var writer = new StreamWriter(outputPath, false, System.Text.Encoding.GetEncoding("shift_jis"))) {
            outDoc.Save(writer);
        }
    }

    static void Main(string[] args) {
        if (args.Length < 2) {
            Console.WriteLine("Usage: XC4E.exe [decrypt|encrypt] <input.xml> [output.xml]");
            return;
        }
        
        string command = args[0].ToLower();
        string inputPath = args[1];
        string outputPath = args.Length > 2 ? args[2] : inputPath.Replace(".xml", 
            command == "decrypt" ? "_decrypted.xml" : "_encrypted.xml");
        
        try {
            if (command == "decrypt") {
                Decrypt(inputPath, outputPath);
                Console.WriteLine("Decrypted: " + inputPath + " -> " + outputPath);
            } else if (command == "encrypt") {
                Encrypt(inputPath, outputPath);
                Console.WriteLine("Encrypted: " + inputPath + " -> " + outputPath);
            } else {
                Console.WriteLine("Unknown command: " + command);
            }
        } catch (Exception ex) {
            Console.WriteLine("Error: " + ex.Message);
            Environment.Exit(1);
        }
    }
}
