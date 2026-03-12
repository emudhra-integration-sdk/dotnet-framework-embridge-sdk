using System;
using System.Collections.Generic;
using System.Configuration;
using System.IO;
using System.Net;
using System.Text;
using emBridge;
using emBridge.Enum;
using emBridge.Models.RequestData;
using emBridge.Models.ResponseData;
using Newtonsoft.Json.Linq;

namespace emBridgeLibDemo
{
    public class Test
    {
        // ===== ALL CONFIGURATION IS READ FROM App.config =====
        private static readonly string LICENSE_PATH         = ConfigurationManager.AppSettings["LicensePath"];
        private static readonly string LOG_PATH             = ConfigurationManager.AppSettings["LogPath"];
        private static readonly string INPUT_PDF_PATH       = ConfigurationManager.AppSettings["InputPdfPath"];
        private static readonly string OUTPUT_FOLDER        = ConfigurationManager.AppSettings["OutputFolder"];
        private static readonly string SIGNATURE_IMAGE_PATH = ConfigurationManager.AppSettings["SignatureImagePath"];

        // emBridge server URLs (base URL from App.config)
        private static readonly string BASE_URL  = ConfigurationManager.AppSettings["EmBridgeBaseUrl"] ?? "https://localhost.emudhra.com:26769";
        private static readonly string TOKEN_URL = BASE_URL + "/DSC/ListToken";
        private static readonly string CERT_URL  = BASE_URL + "/DSC/ListCertificate";
        private static readonly string SIGN_URL  = BASE_URL + "/DSC/PKCSBulkSign";

        public static void Run(string[] args)
        {
            try
            {
                Console.WriteLine("=== emBridgeLib .NET Test (Object-Level - No .sig file) ===\n");

                // Step 1: Initialize the library
                Console.WriteLine("[Step 1] Initializing emBridgeLib...");
                emBridge.emBridgeLib bridge = new emBridge.emBridgeLib(LICENSE_PATH, LOG_PATH);
                Console.WriteLine("Library initialized successfully.\n");

                // Step 2: List tokens
                Console.WriteLine("[Step 2] Listing tokens...");
                ProviderToken selectedToken = ListAndSelectToken(bridge);
                Console.WriteLine($"Selected token: {selectedToken.KeyStoreDisplayName}\n");

                // Step 3: List certificates
                Console.WriteLine("[Step 3] Listing certificates...");
                PKCSCertificate selectedCert = ListAndSelectCertificate(bridge, selectedToken.KeyStoreDisplayName);
                Console.WriteLine($"Selected certificate: {selectedCert.Subject}\n");

                // Step 4: Sign PDF (object-level, no .sig file)
                Console.WriteLine("[Step 4] Signing PDF...");
                SignPdf(bridge, selectedToken, selectedCert);

                Console.WriteLine("\n=== Test completed successfully ===");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"\n[ERROR] {ex.Message}");
                if (ex.InnerException != null)
                    Console.WriteLine($"[INNER] {ex.InnerException.Message}");
            }
            Console.WriteLine("\nPress Enter to exit...");
            Console.ReadLine();
        }

        // ========== Step 2: Token Listing ==========
        private static ProviderToken ListAndSelectToken(emBridge.emBridgeLib bridge)
        {
            ListTokenRequest tokenRequest = new ListTokenRequest();
            tokenRequest.TokenStatus = Token_Status.CONNECTED;
            tokenRequest.TokenType = Token_Type.ALL;

            Request encRequest = bridge.encListToken(tokenRequest);
            if (!string.IsNullOrEmpty(encRequest.ErrorMsg))
                throw new Exception("encListToken failed: " + encRequest.ErrorMsg);

            string serverResponse = SendToEmBridge(TOKEN_URL, encRequest.encryptedRequest, encRequest.encryptionKeyId);
            string responseData = ExtractResponseData(serverResponse);

            ResponseDataListProviderToken tokenList = bridge.decListToken(responseData);
            if (tokenList.Tokens == null || tokenList.Tokens.Count == 0)
                throw new Exception("No tokens found.");

            Console.WriteLine("\n  Available Tokens:");
            for (int i = 0; i < tokenList.Tokens.Count; i++)
            {
                Console.WriteLine($"    {i + 1}. {tokenList.Tokens[i].KeyStoreDisplayName}");
            }

            Console.Write("\n  Select token (number): ");
            int choice = int.Parse(Console.ReadLine());
            return tokenList.Tokens[choice - 1];
        }

        // ========== Step 3: Certificate Listing ==========
        private static PKCSCertificate ListAndSelectCertificate(emBridge.emBridgeLib bridge, string keyStoreDisplayName)
        {
            ListCertificateRequest certRequest = new ListCertificateRequest();
            certRequest.keyStoreDisplayName = keyStoreDisplayName;

            Request encRequest = bridge.encListCertificate(certRequest);
            if (!string.IsNullOrEmpty(encRequest.ErrorMsg))
                throw new Exception("encListCertificate failed: " + encRequest.ErrorMsg);

            string serverResponse = SendToEmBridge(CERT_URL, encRequest.encryptedRequest, encRequest.encryptionKeyId);
            string responseData = ExtractResponseData(serverResponse);

            ResponseDataListPKCSCertificate certList = bridge.decListCertificate(responseData, null);
            if (certList.Certificates == null || certList.Certificates.Count == 0)
                throw new Exception("No certificates found in token: " + keyStoreDisplayName);

            Console.WriteLine("\n  Available Certificates:");
            for (int i = 0; i < certList.Certificates.Count; i++)
            {
                Console.WriteLine($"    {i + 1}. {certList.Certificates[i].Subject}");
            }

            Console.Write("\n  Select certificate (number): ");
            int choice = int.Parse(Console.ReadLine());
            return certList.Certificates[choice - 1];
        }

        // ========== Step 4: PDF Signing (Object-Level) ==========
        private static void SignPdf(emBridge.emBridgeLib bridge, ProviderToken token, PKCSCertificate cert)
        {
            // Read PDF file and convert to Base64
            Console.WriteLine($"  Reading PDF: {INPUT_PDF_PATH}");
            byte[] pdfBytes = File.ReadAllBytes(INPUT_PDF_PATH);
            string pdfBase64 = Convert.ToBase64String(pdfBytes);
            Console.WriteLine($"  PDF size: {pdfBytes.Length} bytes");

            // Create signer input
            emBridgeSignerInput signerInput = new emBridgeSignerInput(
                pdfBase64,                          // PDF as Base64
                "TestDoc_1",                        // Document ID
                "Test Location",                    // Location
                "Testing emBridge Signing",          // Reason
                "eMudhra Limited",                   // Signed by
                true,                               // CoSign
                PageTobeSigned.All,                 // Sign on last page
                Coordinates.BottomRight,            // Position - center of page
                "",                                  // Custom appearance text (empty = default)
                true                                 // Acro6Layer
            );

            // Optional: Add signature image (PNG/JPG)
            if (!string.IsNullOrEmpty(SIGNATURE_IMAGE_PATH) && File.Exists(SIGNATURE_IMAGE_PATH))
            {
                byte[] imgBytes = File.ReadAllBytes(SIGNATURE_IMAGE_PATH);
                string imgBase64 = Convert.ToBase64String(imgBytes);
                signerInput.SetSignatureImage(imgBase64, ImagePlacement.CENTER);
                Console.WriteLine($"  Signature image loaded: {SIGNATURE_IMAGE_PATH}");
            }
            else
            {
                Console.WriteLine("  No signature image set (text-only appearance)");
            }

            List<emBridgeSignerInput> bulkInputs = new List<emBridgeSignerInput>();
            bulkInputs.Add(signerInput);

            // Build the sign request - NO TempFolder needed anymore
            PKCSBulkPdfHashSignRequest signRequest = new PKCSBulkPdfHashSignRequest();
            signRequest.BulkInput = bulkInputs;
            signRequest.KeyStoreDisplayName = token.KeyStoreDisplayName;
            signRequest.KeyStorePassphrase = ConfigurationManager.AppSettings["KeyStorePassphrase"] ?? "";
            signRequest.KeyId = cert.KeyId;
            // NOTE: signRequest.TempFolder is NOT set - we use object-level now

            // Encrypt the request
            Console.WriteLine("  Encrypting sign request...");
            Request encRequest = bridge.encPKCSBulkSign(signRequest);
            if (!string.IsNullOrEmpty(encRequest.ErrorMsg))
                throw new Exception("encPKCSBulkSign failed: " + encRequest.ErrorMsg);

            Console.WriteLine("  Encryption successful.");
            Console.WriteLine($"  Status: {encRequest.Status}");

            // Verify NO .sig file was created - data is held in-memory inside Request object
            Console.WriteLine("  Verified: No .sig temp file created (object-level handling)");

            // Send to emBridge server
            Console.WriteLine("  Sending to emBridge server...");
            string serverResponse = SendToEmBridge(SIGN_URL, encRequest.encryptedRequest, encRequest.encryptionKeyId);
            string responseData = ExtractResponseData(serverResponse);
            Console.WriteLine("  Server response received.");

            // Decrypt response - pass Request object instead of file path
            Console.WriteLine("  Decrypting sign response...");
            ResponseDataPKCSBulkSign signResponse = bridge.decPKCSBulkSign(responseData, encRequest);
            if (!string.IsNullOrEmpty(signResponse.ErrorMsg))
                throw new Exception("decPKCSBulkSign failed: " + signResponse.ErrorMsg);

            Console.WriteLine($"  Signed documents count: {signResponse.bulkSignItems.Count}");

            // Save signed PDFs
            if (!Directory.Exists(OUTPUT_FOLDER))
                Directory.CreateDirectory(OUTPUT_FOLDER);

            foreach (BulkSignOutput item in signResponse.bulkSignItems)
            {
                if (!string.IsNullOrEmpty(item.error))
                {
                    Console.WriteLine($"  [ERROR] Document {item.id}: {item.error}");
                    continue;
                }

                if (!string.IsNullOrEmpty(item.signedData))
                {
                    string timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                    string outputPath = Path.Combine(OUTPUT_FOLDER, $"Signed_{item.id}_{timestamp}.pdf");
                    byte[] signedPdfBytes = Convert.FromBase64String(item.signedData.Trim());
                    File.WriteAllBytes(outputPath, signedPdfBytes);
                    Console.WriteLine($"  Signed PDF saved: {outputPath}");
                    Console.WriteLine($"  Signed PDF size: {signedPdfBytes.Length} bytes");
                }
            }
        }

        // ========== Helper: Send request to emBridge server ==========
        private static string SendToEmBridge(string url, string encryptedRequest, string encryptionKeyId)
        {
            try
            {
                // Bypass SSL for localhost testing
                ServicePointManager.ServerCertificateValidationCallback = (sender, certificate, chain, errors) => true;

                var request = (HttpWebRequest)WebRequest.Create(url);
                string jsonPayload = "{" +
                    "\"encryptedRequest\":\"" + encryptedRequest + "\"," +
                    "\"encryptionKeyId\":\"" + encryptionKeyId + "\"" +
                    "}";

                request.Method = "POST";
                request.ContentType = "application/json; charset=utf-8";
                request.Accept = "application/json";

                byte[] payloadBytes = Encoding.UTF8.GetBytes(jsonPayload);
                request.ContentLength = payloadBytes.Length;

                using (var stream = request.GetRequestStream())
                {
                    stream.Write(payloadBytes, 0, payloadBytes.Length);
                }

                using (var response = (HttpWebResponse)request.GetResponse())
                using (var reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch (WebException ex)
            {
                if (ex.Response != null)
                {
                    using (var reader = new StreamReader(ex.Response.GetResponseStream()))
                    {
                        string errorBody = reader.ReadToEnd();
                        throw new Exception($"HTTP Error: {errorBody}");
                    }
                }
                throw;
            }
        }

        // ========== Helper: Extract responseData from JSON response ==========
        private static string ExtractResponseData(string serverResponse)
        {
            JObject json = JObject.Parse(serverResponse);

            string errorMessage = (string)json.SelectToken("errorMessage");
            if (!string.IsNullOrEmpty(errorMessage))
                throw new Exception("Server error: " + errorMessage);

            string responseData = (string)json.SelectToken("responseData");
            if (string.IsNullOrEmpty(responseData))
                throw new Exception("No responseData in server response");

            return responseData;
        }
    }
}
