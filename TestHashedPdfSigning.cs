using System;
using System.Collections.Generic;
using System.Configuration;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using emBridge;
using emBridge.Enum;
using emBridge.Models.RequestData;
using emBridge.Models.ResponseData;
using emBridge.text;
using emBridge.text.pdf;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace emBridgeLibDemo
{
    /// <summary>
    /// CLIENT REFERENCE CLASS - PDF Signing Demo
    ///
    /// This class demonstrates TWO signing approaches:
    ///
    ///   Option 1 - Client-Side Hashing with Configurable Appearance
    ///     - Client prepares PDF appearance (position, page, image) using iText classes
    ///     - Client extracts range stream and generates SHA-256 hash
    ///     - Client builds preSignedData JSON
    ///     - SDK only handles: encryption, decryption, and signature embedding
    ///     - Output: Fully signed PDF with visible signature
    ///     - Entry point: TestHashedPdfWithAppearance()
    ///
    ///   Option 2 - Normal Flow (SDK Handles Everything)
    ///     - SDK handles appearance, hashing, and signature embedding internally
    ///     - Client just provides PDF, appearance settings, and credentials
    ///     - Original working flow from Test.cs
    ///     - Entry point: Test.Run()
    ///
    /// NOTE: ENC/DEC operations are handled by the emBridgeLib.dll (external DLL).
    /// </summary>
    class TestHashedPdfSigning
    {
        static void Main(string[] args)
        {
            Console.WriteLine("=== emBridgeLib Signing Demo ===\n");
            Console.WriteLine("Select signing flow:");
            Console.WriteLine("  1. Client-Side Hashing with Configurable Appearance (Client generates hash)");
            Console.WriteLine("  2. Normal Flow - SDK Handles Everything (SDK generates hash)");
            Console.Write("\nEnter choice (1 or 2): ");
            string choice = Console.ReadLine();

            if (choice == "2")
                Test.Run(args);
            else
                TestHashedPdfWithAppearance();
        }

        // ===== ALL CONFIGURATION IS READ FROM App.config =====
        private static readonly string LICENSE_PATH        = ConfigurationManager.AppSettings["LicensePath"];
        private static readonly string LOG_PATH            = ConfigurationManager.AppSettings["LogPath"];
        private static readonly string INPUT_PDF_PATH      = ConfigurationManager.AppSettings["InputPdfPath"];
        private static readonly string OUTPUT_FOLDER       = ConfigurationManager.AppSettings["OutputFolder"];
        private static readonly string SIGNATURE_IMAGE_PATH = ConfigurationManager.AppSettings["SignatureImagePath"];

        // emBridge server URLs (base URL from App.config)
        private static readonly string BASE_URL  = ConfigurationManager.AppSettings["EmBridgeBaseUrl"] ?? "https://localhost.emudhra.com:26769";
        private static readonly string TOKEN_URL = BASE_URL + "/DSC/ListToken";
        private static readonly string CERT_URL  = BASE_URL + "/DSC/ListCertificate";
        private static readonly string SIGN_URL  = BASE_URL + "/DSC/PKCSBulkSign";


        // ================================================================
        //  FLOW A: Full PDF Signing with Configurable Appearance
        // ================================================================

        /// <summary>
        /// FLOW A ENTRY POINT - FULLY CLIENT-SIDE: Appearance, Hashing, PreSignedData — all on client.
        /// SDK only handles: encryption, decryption, and signature embedding.
        ///
        /// Complete flow:
        ///   Step 1: Initialize emBridgeLib
        ///   Step 2: List tokens and select one
        ///   Step 3: List certificates and select one
        ///   Step 4: CLIENT prepares PDF with appearance (PdfStamper, PdfSignatureAppearance)
        ///   Step 5: CLIENT extracts range stream bytes from prepared PDF
        ///   Step 6: CLIENT generates SHA-256 hash of range stream
        ///   Step 7: CLIENT builds preSignedData JSON
        ///   Step 8: Pass hash + preSignedData to SDK's encPKCSBulkSignHash() → send → decrypt
        ///   Step 9: Save signed PDF
        /// </summary>
        public static void TestHashedPdfWithAppearance()
        {
            try
            {
                Console.WriteLine("=== FLOW A: Fully Client-Side PDF Signing ===\n");

                // Step 1: Initialize the emBridgeLib library (needed only for enc/dec)
                Console.WriteLine("[Step 1] Initializing emBridgeLib...");
                emBridge.emBridgeLib bridge = new emBridge.emBridgeLib(LICENSE_PATH, LOG_PATH);
                Console.WriteLine("Library initialized successfully.\n");

                // Step 2: List available tokens and select one
                Console.WriteLine("[Step 2] Listing tokens...");
                ProviderToken selectedToken = ListAndSelectToken(bridge);
                Console.WriteLine($"Selected token: {selectedToken.KeyStoreDisplayName}\n");

                // Step 3: List certificates for the selected token
                Console.WriteLine("[Step 3] Listing certificates...");
                PKCSCertificate selectedCert = ListAndSelectCertificate(bridge, selectedToken.KeyStoreDisplayName);
                Console.WriteLine($"Selected certificate: {selectedCert.Subject}\n");

                // ──────────────────────────────────────────────────────────
                //  CONFIGURABLE PARAMETERS (Clients should modify these)
                // ──────────────────────────────────────────────────────────
                string documentId         = "Document_1";             // Unique document identifier
                string signatureLocation  = "New Delhi";              // Location text shown in signature
                string signatureReason    = "Document Approval";      // Reason text shown in signature
                string signedByName       = "Authorized Signatory";   // Signer name shown in signature
                bool   enableCoSign       = true;                     // true = allow additional signatures
                bool   useAcro6Layer      = true;                     // true = Acrobat 6 compatible layer

                // Signature position on page — "x1,y1,x2,y2" (PDF points)
                //   TopLeft:      "25,725,145,785"    TopMiddle:    "225,725,345,785"    TopRight:    "425,725,545,785"
                //   CenterLeft:   "25,425,145,485"    CenterMiddle: "225,425,345,485"    CenterRight: "425,425,545,485"
                //   BottomLeft:   "25,100,145,160"    BottomMiddle: "225,100,345,160"    BottomRight: "425,100,545,160"
                string signatureCoords = "425,100,545,160";           // BottomRight

                // Which pages to sign — "first", "last", "all", or comma-separated page numbers
                string pagesToSign = "all";

                // Signature image (PNG/JPG) — set to null or empty for text-only
                string signatureImagePath = SIGNATURE_IMAGE_PATH;

                // Token credentials (configured in App.config)
                string keyStorePassphrase = ConfigurationManager.AppSettings["KeyStorePassphrase"] ?? "";
                // ──────────────────────────────────────────────────────────

                // Step 4-7: CLIENT prepares PDF, extracts range stream, hashes, builds preSignedData
                Console.WriteLine("[Step 4-7] Client-side: Preparing PDF appearance, extracting range stream, hashing...");
                byte[] pdfBytes = File.ReadAllBytes(INPUT_PDF_PATH);
                Console.WriteLine($"  PDF size: {pdfBytes.Length} bytes");

                // Call the fully client-side method
                string rangeStreamBase64;
                string preSignedDataJson;
                PreparePdfAndExtractRangeStream(
                    pdfBytes,
                    documentId,
                    signatureLocation,
                    signatureReason,
                    signedByName,
                    enableCoSign,
                    useAcro6Layer,
                    signatureCoords,
                    pagesToSign,
                    signatureImagePath,
                    out rangeStreamBase64,
                    out preSignedDataJson
                );

                // CLIENT generates SHA-256 hash of the range stream
                Console.WriteLine("  Generating SHA-256 hash on client side...");
                string pdfHash = GeneratePdfHashFromRangeStream(rangeStreamBase64);
                Console.WriteLine($"  SHA-256 Hash: {pdfHash}\n");

                // Step 8: Pass client hash + preSignedData to SDK (SDK only encrypts)
                Console.WriteLine("[Step 8] Encrypting with client hash and sending to server...");
                Dictionary<string, string> clientHashes = new Dictionary<string, string>();
                clientHashes.Add(documentId, pdfHash);

                Request encRequest = bridge.encPKCSBulkSignHash(
                    preSignedDataJson,
                    clientHashes,
                    selectedToken.KeyStoreDisplayName,
                    keyStorePassphrase,
                    selectedCert.KeyId
                );
                Console.WriteLine("preSignedDataJson" + preSignedDataJson);
                if (!string.IsNullOrEmpty(encRequest.ErrorMsg))
                    throw new Exception("encPKCSBulkSignHash failed: " + encRequest.ErrorMsg);

                Console.WriteLine($"  Encryption Status: {encRequest.Status}");

                // Send to server
                string serverResponse = SendToEmBridge(SIGN_URL, encRequest.encryptedRequest, encRequest.encryptionKeyId);
                string responseData = ExtractResponseData(serverResponse);
                Console.WriteLine("  Server response received.");

                // Decrypt — SDK returns raw PKCS#7 signature (NO embedding/padding)
                Console.WriteLine("[Step 9] Decrypting server response (raw PKCS#7)...");
                ResponseDataPKCSBulkSign signResponse = bridge.decPKCSBulkSignRaw(responseData);
                if (!string.IsNullOrEmpty(signResponse.ErrorMsg))
                    throw new Exception("decPKCSBulkSignRaw failed: " + signResponse.ErrorMsg);

                Console.WriteLine("  Raw PKCS#7 signature received.\n");

                // Step 10: CLIENT-SIDE — Pad and embed PKCS#7 signature into pre-signed PDF
                Console.WriteLine("[Step 10] Client-side: Padding and embedding signature into PDF...");
                foreach (BulkSignOutput item in signResponse.bulkSignItems)
                {
                    if (!string.IsNullOrEmpty(item.error))
                    {
                        Console.WriteLine($"  [ERROR] Document {item.id}: {item.error}");
                        continue;
                    }

                    if (!string.IsNullOrEmpty(item.signedData))
                    {
                        // Client does the padding + embedding (same as SDK's SignClose)
                        byte[] signedPdfBytes = EmbedSignatureIntoPdf(item.signedData, preSignedDataJson, documentId);
                        item.signedData = Convert.ToBase64String(signedPdfBytes);
                        Console.WriteLine($"  Document {item.id}: Signature embedded ({signedPdfBytes.Length} bytes)");
                    }
                }

                Console.WriteLine("  Signing completed successfully.\n");

                // Step 11: Save the signed PDF
                Console.WriteLine("[Step 11] Saving signed PDF...");
                SaveSignedPdfs(signResponse);

                Console.WriteLine("\n=== Client-Side Signing completed successfully ===");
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


        // ================================================================
        //  FLOW A METHODS
        // ================================================================

        /// <summary>
        /// Creates an emBridgeSignerInput with fully configurable signature appearance.
        ///
        /// This method uses the PageTobeSigned enum constructor.
        /// For custom page numbers, use the overload with pageNumbers parameter.
        /// For page-level coordinates, use the overload with pageLevelCoordinates parameter.
        /// </summary>
        /// <param name="pdfBase64">PDF file content as base64 string</param>
        /// <param name="documentId">Unique document identifier for request/response correlation</param>
        /// <param name="location">Location text displayed in signature (e.g., "New Delhi")</param>
        /// <param name="reason">Reason text displayed in signature (e.g., "Approved")</param>
        /// <param name="signedBy">Signer name displayed in signature</param>
        /// <param name="coSign">true to allow additional signatures on the PDF</param>
        /// <param name="pagesToSign">Which pages to place the signature on</param>
        /// <param name="coordinates">Signature position on the page</param>
        /// <param name="appearanceText">Custom appearance text (empty string = default appearance)</param>
        /// <param name="isAcro6Layer">true for Acrobat 6 compatible layer</param>
        /// <returns>Configured emBridgeSignerInput</returns>
        public static emBridgeSignerInput CreateSignerInput(
            string pdfBase64,
            string documentId,
            string location,
            string reason,
            string signedBy,
            bool coSign,
            PageTobeSigned pagesToSign,
            Coordinates coordinates,
            string appearanceText,
            bool isAcro6Layer)
        {
            return new emBridgeSignerInput(
                pdfBase64,
                documentId,
                location,
                reason,
                signedBy,
                coSign,
                pagesToSign,
                coordinates,
                appearanceText,
                isAcro6Layer
            );
        }

        /// <summary>
        /// Overload: Creates emBridgeSignerInput with specific page numbers.
        /// Use this when you want to sign only specific pages (e.g., "1,3,5").
        /// </summary>
        /// <param name="pageNumbers">Comma-separated page numbers (e.g., "1,3,5")</param>
        public static emBridgeSignerInput CreateSignerInput(
            string pdfBase64,
            string documentId,
            string location,
            string reason,
            string signedBy,
            bool coSign,
            Coordinates coordinates,
            string pageNumbers,
            string appearanceText,
            bool isAcro6Layer)
        {
            return new emBridgeSignerInput(
                pdfBase64,
                documentId,
                location,
                reason,
                signedBy,
                coSign,
                coordinates,
                pageNumbers,
                appearanceText,
                isAcro6Layer
            );
        }

        /// <summary>
        /// Overload: Creates emBridgeSignerInput with page-level coordinate positioning.
        /// Use this for precise control over signature placement on different pages.
        /// </summary>
        /// <param name="pageLevelCoordinates">Format: "pageNum-x1,y1,x2,y2;pageNum-x1,y1,x2,y2"
        /// Example: "1-100,100,300,200;3-50,50,250,150"</param>
        public static emBridgeSignerInput CreateSignerInput(
            string pdfBase64,
            string documentId,
            string location,
            string reason,
            string signedBy,
            bool coSign,
            string pageLevelCoordinates,
            string appearanceText,
            bool isAcro6Layer)
        {
            return new emBridgeSignerInput(
                pdfBase64,
                documentId,
                location,
                reason,
                signedBy,
                coSign,
                pageLevelCoordinates,
                appearanceText,
                isAcro6Layer
            );
        }

        /// <summary>
        /// Configures a signature image on the signer input.
        ///
        /// Supported image formats: PNG, JPG
        /// The image will be displayed in the signature appearance at the specified placement.
        /// Pass null or empty imagePath to skip (text-only signature).
        /// </summary>
        /// <param name="signerInput">The emBridgeSignerInput to configure</param>
        /// <param name="imagePath">Full path to signature image file (PNG/JPG), or null to skip</param>
        /// <param name="placement">Where to place the image relative to signature text</param>
        public static void ConfigureSignatureImage(
            emBridgeSignerInput signerInput,
            string imagePath,
            ImagePlacement placement)
        {
            if (!string.IsNullOrEmpty(imagePath) && File.Exists(imagePath))
            {
                byte[] imgBytes = File.ReadAllBytes(imagePath);
                string imgBase64 = Convert.ToBase64String(imgBytes);
                signerInput.SetSignatureImage(imgBase64, placement);
                Console.WriteLine($"  Signature image loaded: {imagePath} (Placement: {placement})");
            }
            else
            {
                Console.WriteLine("  No signature image set (text-only appearance).");
            }
        }

        /// <summary>
        /// Overload: Configures a signature image from a base64-encoded image string.
        /// Use this when the image is already in base64 format (e.g., from a database).
        /// </summary>
        /// <param name="signerInput">The emBridgeSignerInput to configure</param>
        /// <param name="imageBase64">Base64-encoded image content (PNG/JPG)</param>
        /// <param name="placement">Where to place the image relative to signature text</param>
        public static void ConfigureSignatureImageFromBase64(
            emBridgeSignerInput signerInput,
            string imageBase64,
            ImagePlacement placement)
        {
            if (!string.IsNullOrEmpty(imageBase64))
            {
                signerInput.SetSignatureImage(imageBase64, placement);
                Console.WriteLine($"  Signature image set from base64 (Placement: {placement})");
            }
            else
            {
                Console.WriteLine("  No signature image set (text-only appearance).");
            }
        }

        // ================================================================
        //  FLOW A CORE: Fully Client-Side PDF Preparation + Range Stream Extraction
        // ================================================================

        /// <summary>
        /// FULLY CLIENT-SIDE: Prepares the PDF with signature appearance and extracts
        /// the range stream bytes for hashing. NO SDK methods called here.
        ///
        /// This method uses iText PDF classes from emBridgeLib.dll directly:
        ///   - PdfReader: reads the PDF
        ///   - PdfStamper: creates signature placeholder
        ///   - PdfSignatureAppearance: configures visible signature appearance
        ///   - PreClose: finalizes the signature dictionary
        ///
        /// Outputs:
        ///   - rangeStreamBase64: the byte range data that must be hashed with SHA-256
        ///   - preSignedDataJson: JSON string needed by encPKCSBulkSignHash/decPKCSBulkSign
        /// </summary>
        public static void PreparePdfAndExtractRangeStream(
            byte[] pdfBytes,
            string documentId,
            string location,
            string reason,
            string signedBy,
            bool coSign,
            bool isAcro6Layer,
            string signatureCoords,
            string pagesToSign,
            string signatureImagePath,
            out string rangeStreamBase64,
            out string preSignedDataJson)
        {
            int contentEstimated = 8192 * 2;
            long currentMillis = DateTime.Now.Millisecond;

            // 1. Read the PDF
            PdfReader reader = new PdfReader(pdfBytes);
            Console.WriteLine($"  PDF pages: {reader.NumberOfPages}");

            // 2. Create PdfStamper with signature
            MemoryStream os = new MemoryStream();
            PdfStamper stamper = PdfStamper.CreateSignature(reader, os, '\0', null, coSign);
            PdfSignatureAppearance appearance = stamper.SignatureAppearance;

            // 3. Configure appearance text
            StringBuilder layer2text = new StringBuilder();
            layer2text.Append("Digitally Signed.\n");
            if (!string.IsNullOrWhiteSpace(signedBy))
            {
                layer2text.Append(string.Format("Name: {0} \n", signedBy));
                appearance.Contact = signedBy;
            }
            appearance.SignDate = DateTime.Now.AddMinutes(1);
            layer2text.Append(string.Format("Date: {0} \n", appearance.SignDate.ToString("dd-MMM-yyyy HH:mm:ss")));
            if (!string.IsNullOrWhiteSpace(reason))
            {
                layer2text.Append(string.Format("Reason: {0} \n", reason));
                appearance.Reason = reason;
            }
            if (!string.IsNullOrWhiteSpace(location))
            {
                layer2text.Append(string.Format("Location: {0} \n", location));
                appearance.Location = location;
            }
            appearance.Layer2Text = layer2text.ToString();
            appearance.Layer2Font = new Font(Font.FontFamily.HELVETICA, 8);
            appearance.Acro6Layers = isAcro6Layer;
            appearance.CertificationLevel = PdfSignatureAppearance.NOT_CERTIFIED;

            // 4. Configure signature image (optional)
            if (!string.IsNullOrEmpty(signatureImagePath) && File.Exists(signatureImagePath))
            {
                try
                {
                    byte[] imgBytes = File.ReadAllBytes(signatureImagePath);
                    emBridge.text.Image sigImage = emBridge.text.Image.GetInstance(imgBytes);
                    appearance.SignatureGraphic = sigImage;
                    appearance.SignatureRenderingMode = PdfSignatureAppearance.RenderingMode.GRAPHIC_AND_DESCRIPTION;
                    appearance.ImagePlacementMode = ImagePlacement.CENTER;
                    Console.WriteLine($"  Signature image loaded: {signatureImagePath}");
                }
                catch (Exception imgEx)
                {
                    Console.WriteLine($"  Warning: Failed to set signature image - {imgEx.Message}");
                }
            }
            else
            {
                Console.WriteLine("  No signature image set (text-only appearance).");
            }
            Console.WriteLine("  Appearance text configured.");

            // 5. Determine pages to sign
            int[] pages;
            string pagesLower = pagesToSign.Trim().ToLower();
            if (pagesLower == "first")
            {
                pages = new int[] { 1 };
            }
            else if (pagesLower == "last")
            {
                pages = new int[] { reader.NumberOfPages };
            }
            else if (pagesLower == "all")
            {
                pages = new int[reader.NumberOfPages];
                for (int i = 0; i < reader.NumberOfPages; i++)
                    pages[i] = i + 1;
            }
            else
            {
                // Comma-separated page numbers: "1,3,5"
                string[] parts = pagesToSign.Split(',');
                List<int> pageList = new List<int>();
                foreach (string p in parts)
                {
                    if (p.Trim() != "")
                        pageList.Add(int.Parse(p.Trim()));
                }
                pages = pageList.ToArray();
            }

            // 6. Parse signature coordinates "x1,y1,x2,y2"
            string[] coords = signatureCoords.Split(',');
            float x1, y1, x2, y2;
            try
            {
                float.TryParse(coords[0], out x1);
                float.TryParse(coords[1], out y1);
                float.TryParse(coords[2], out x2);
                float.TryParse(coords[3], out y2);
            }
            catch
            {
                x1 = 425; y1 = 100; x2 = 545; y2 = 160; // Default: BottomRight
            }

            // 7. Set visible signature rectangles for each page
            List<Rectangle> rectList = new List<Rectangle>();
            foreach (int pg in pages)
            {
                rectList.Add(new Rectangle(x1, y1, x2, y2));
            }
            appearance.SetVisibleSignature(rectList.ToArray(), pages, "Signature" + currentMillis.ToString());
            Console.WriteLine($"  Signature position set on {pages.Length} page(s).");

            // 8. Create PdfSignature dictionary
            PdfSignature dic = new PdfSignature(PdfName.ADOBE_PPKLITE, PdfName.ADBE_PKCS7_DETACHED);
            dic.Date = new PdfDate(appearance.SignDate);
            dic.Contact = appearance.Contact;
            dic.SignatureCreator = "eMudhra";
            if (appearance.Reason != null) dic.Reason = appearance.Reason;
            if (appearance.Location != null) dic.Location = appearance.Location;
            appearance.CryptoDictionary = dic;

            // 9. PreClose — finalizes the signature placeholder in the PDF
            Dictionary<PdfName, int> exc = new Dictionary<PdfName, int>();
            exc.Add(PdfName.CONTENTS, contentEstimated * 2 + 2);
            appearance.PreClose(exc);
            Console.WriteLine("  PDF appearance prepared and PreClosed.");

            // 10. Extract position and buffer for preSignedData
            long position = appearance.exclusionLocations[PdfName.CONTENTS].Position;
            long outBufferSize = appearance.Sigout.Length;

            // Write pre-signed PDF to temp file (for decPKCSBulkSign to embed signature later)
            string tempDir = Path.GetTempPath();
            string tempFilePath = Path.Combine(tempDir, "embridge_presign_" + Guid.NewGuid().ToString("N") + ".tmp");
            using (FileStream fs = new FileStream(tempFilePath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                fs.Write(appearance.Sigout.Buffer, 0, (int)appearance.Sigout.Length);
            }
            Console.WriteLine($"  Pre-signed PDF written to temp file ({outBufferSize} bytes).");

            // 11. Extract range stream bytes — THIS IS WHAT THE CLIENT MUST HASH
            Stream rangeStream = appearance.GetRangeStream();
            MemoryStream rangeMs = new MemoryStream();
            byte[] buffer = new byte[contentEstimated];
            int read;
            while ((read = rangeStream.Read(buffer, 0, contentEstimated)) > 0)
            {
                rangeMs.Write(buffer, 0, read);
            }
            byte[] rangeBytes = rangeMs.ToArray();
            rangeStreamBase64 = Convert.ToBase64String(rangeBytes);
            Console.WriteLine($"  Range stream extracted ({rangeBytes.Length} bytes) — ready for client-side hashing.");

            // 12. Build preSignedData JSON — same format that decPKCSBulkSign expects
            //     This is the DocumentStructure format used internally by the SDK
            string preSignedDocument = $"{position};{outBufferSize};TEMPFILE:{tempFilePath}";
            var docStructure = new[]
            {
                new
                {
                    SignedDocument = "",
                    DocumentHash = "",          // Will be filled by encPKCSBulkSignHash
                    PreSignedDocument = preSignedDocument,
                    DocId = documentId,
                    ErrorMessage = (string)null,
                    ErrorCode = (string)null,
                    Status = 0
                }
            };
            preSignedDataJson = JsonConvert.SerializeObject(docStructure);
            Console.WriteLine("  PreSignedData JSON built on client side.");
        }

        /// <summary>
        /// Builds a PKCSBulkPdfHashSignRequest with signature appearance configuration.
        /// (Used by bulk signing example and backward-compatible flows)
        /// </summary>
        public static PKCSBulkPdfHashSignRequest PrepareSignRequestWithAppearance(
            List<emBridgeSignerInput> signerInputs,
            string keyStoreDisplayName,
            string keyStorePassphrase,
            string keyId)
        {
            PKCSBulkPdfHashSignRequest signRequest = new PKCSBulkPdfHashSignRequest();
            signRequest.KeyStoreDisplayName = keyStoreDisplayName;
            signRequest.KeyStorePassphrase = keyStorePassphrase;
            signRequest.KeyId = keyId;
            signRequest.BulkInput = signerInputs;

            return signRequest;
        }

        /// <summary>
        /// CLIENT-SIDE HASHING: Generates SHA-256 hash from the range stream bytes.
        ///
        /// The range stream is the byte ranges of the prepared PDF that are covered
        /// by the digital signature (everything except the /Contents placeholder).
        ///
        /// This is what the CLIENT must hash — not the raw PDF file.
        /// The SDK returns these bytes via preparePdfForHashing().
        /// </summary>
        /// <param name="rangeStreamBase64">Base64-encoded range stream from PdfHashPreparationItem.RangeStreamBase64</param>
        /// <returns>SHA-256 hash as lowercase hex string (64 characters)</returns>
        public static string GeneratePdfHashFromRangeStream(string rangeStreamBase64)
        {
            // Decode the range stream bytes from base64
            byte[] rangeBytes = Convert.FromBase64String(rangeStreamBase64);
            Console.WriteLine($"  Range stream size: {rangeBytes.Length} bytes");

            // Generate SHA-256 hash — this is the CLIENT's responsibility
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hashBytes = sha256.ComputeHash(rangeBytes);

                // Convert to lowercase hex string (format expected by emBridge server)
                StringBuilder hexBuilder = new StringBuilder(hashBytes.Length * 2);
                foreach (byte b in hashBytes)
                {
                    hexBuilder.Append(b.ToString("x2"));
                }
                return hexBuilder.ToString();
            }
        }

        /// <summary>
        /// CLIENT-SIDE SIGNATURE EMBEDDING: Pads the PKCS#7 signature and embeds it
        /// into the pre-signed PDF at the correct /Contents position.
        ///
        /// This is the client-side equivalent of the SDK's internal SignClose() method.
        ///
        /// Steps:
        ///   1. Decode raw PKCS#7 signature from base64
        ///   2. Pad to 16384 bytes (zero-filled)
        ///   3. Read the pre-signed PDF from temp file
        ///   4. Write padded signature at the /Contents position
        ///   5. Return the fully signed PDF bytes
        /// </summary>
        /// <param name="pkcs7Base64">Raw PKCS#7 signature as base64 (from server response)</param>
        /// <param name="preSignedDataJson">PreSignedData JSON built during PDF preparation</param>
        /// <param name="documentId">Document ID to find the correct entry in preSignedData</param>
        /// <returns>Fully signed PDF bytes</returns>
        public static byte[] EmbedSignatureIntoPdf(string pkcs7Base64, string preSignedDataJson, string documentId)
        {
            // Parse preSignedData to get position, size, and temp file path
            var docStructures = JsonConvert.DeserializeObject<JArray>(preSignedDataJson);
            string preSignedDocument = null;
            foreach (JObject doc in docStructures)
            {
                if ((string)doc["DocId"] == documentId)
                {
                    preSignedDocument = (string)doc["PreSignedDocument"];
                    break;
                }
            }
            if (string.IsNullOrEmpty(preSignedDocument))
                throw new Exception("PreSignedDocument not found for DocId: " + documentId);

            // Parse preSignedDocument format: "position;bufferSize;TEMPFILE:path"
            string[] parts = preSignedDocument.Split(new char[] { ';' }, 3);
            int position = 0;
            int.TryParse(parts[0].Trim(), out position);

            // 1. Decode the raw PKCS#7 signature
            byte[] sigBytes = Convert.FromBase64String(pkcs7Base64.Trim());
            Console.WriteLine($"  Raw PKCS#7 size: {sigBytes.Length} bytes");

            // 2. Pad signature to 16384 bytes (must match contentEstimated = 8192 * 2)
            byte[] paddedSig = new byte[16384];
            Array.Copy(sigBytes, 0, paddedSig, 0, sigBytes.Length);

            // 3. Build the PdfDictionary with hex-encoded padded signature
            PdfDictionary dic2 = new PdfDictionary();
            dic2.Put(PdfName.CONTENTS, new PdfString(paddedSig).SetHexWriting(true));

            // 4. Read the pre-signed PDF from temp file
            byte[] bout;
            string dataRef = parts[2].Trim();
            if (dataRef.StartsWith("TEMPFILE:"))
            {
                string tempPath = dataRef.Substring(9);
                bout = File.ReadAllBytes(tempPath);
                // Clean up temp file after reading
                try { File.Delete(tempPath); } catch { }
            }
            else
            {
                bout = Convert.FromBase64String(dataRef);
            }

            // 5. Calculate exclusion locations (same as SDK's SignClose)
            Dictionary<PdfName, int> exclusionSizes = new Dictionary<PdfName, int>();
            exclusionSizes.Add(PdfName.CONTENTS, 16384 * 2 + 2);

            Dictionary<PdfName, PdfLiteral> exclusionLocations = new Dictionary<PdfName, PdfLiteral>();
            PdfLiteral litEL = new PdfLiteral(80);
            exclusionLocations.Add(PdfName.BYTERANGE, litEL);
            foreach (KeyValuePair<PdfName, int> entry in exclusionSizes)
            {
                PdfName key = entry.Key;
                int v = entry.Value;
                litEL = new PdfLiteral(v);
                exclusionLocations.Add(key, litEL);
            }
            exclusionLocations[PdfName.CONTENTS].Position = position;
            exclusionLocations.Remove(PdfName.BYTERANGE);

            // 6. Write the padded signature into the pre-signed PDF at the correct position
            ByteBuffer bf = new ByteBuffer();
            foreach (PdfName key in dic2.Keys)
            {
                PdfObject obj = dic2.Get(key);
                PdfLiteral lit = new PdfLiteral(1);
                exclusionLocations.TryGetValue(key, out lit);
                if (lit == null)
                    throw new Exception("Signature key not found in exclusion locations: " + key.ToString());

                bf.Reset();
                obj.ToPdf(null, bf);
                if (bf.Size > lit.PosLength)
                    throw new Exception("Signature too large: " + bf.Size + " bytes, reserved: " + lit.PosLength + " bytes");

                Array.Copy(bf.Buffer, 0, bout, lit.Position, bf.Size);
            }

            Console.WriteLine($"  Signature embedded at position {position} in PDF ({bout.Length} bytes)");
            return bout;
        }

        /// <summary>
        /// Calls the NEW SDK method encPKCSBulkSignHash() with client-generated hashes,
        /// sends the encrypted request to the server, and decrypts the response.
        ///
        /// Flow:
        ///   1. encPKCSBulkSignHash() takes client hashes + preSignedData → creates encrypted request
        ///   2. Encrypted payload is sent to emBridge server
        ///   3. decPKCSBulkSign() decrypts and embeds PKCS#7 signature into the prepared PDF
        ///   4. Returns fully signed PDF
        /// </summary>
        /// <param name="bridge">Initialized emBridgeLib instance</param>
        /// <param name="prepResponse">Response from preparePdfForHashing()</param>
        /// <param name="clientHashes">Dictionary of DocId -> SHA-256 hex hash (generated by client)</param>
        /// <returns>Decrypted response with fully signed PDFs</returns>
        public static ResponseDataPKCSBulkSign CallEncMethodWithClientHash(
            emBridge.emBridgeLib bridge,
            PdfHashPreparationResponse prepResponse,
            Dictionary<string, string> clientHashes)
        {
            // Call the NEW SDK method: encPKCSBulkSignHash()
            // This accepts the client-generated hashes (NOT generated inside SDK)
            // and creates the encrypted request with preSignedData for signature embedding.
            Request encRequest = bridge.encPKCSBulkSignHash(prepResponse, clientHashes);

            if (!string.IsNullOrEmpty(encRequest.ErrorMsg))
                throw new Exception("encPKCSBulkSignHash failed: " + encRequest.ErrorMsg);

            Console.WriteLine($"  Encryption Status: {encRequest.Status}");

            // Send encrypted request to emBridge server
            string serverResponse = SendToEmBridge(SIGN_URL, encRequest.encryptedRequest, encRequest.encryptionKeyId);
            string responseData = ExtractResponseData(serverResponse);
            Console.WriteLine("  Server response received.");

            // Decrypt response - library embeds PKCS#7 signature into prepared PDF
            // Pass encRequest (contains preSignedData for signature embedding)
            ResponseDataPKCSBulkSign signResponse = bridge.decPKCSBulkSign(responseData, encRequest);

            if (!string.IsNullOrEmpty(signResponse.ErrorMsg))
                throw new Exception("decPKCSBulkSign failed: " + signResponse.ErrorMsg);

            return signResponse;
        }

        /// <summary>
        /// Saves signed PDFs from the response to the output folder.
        /// Each signed PDF contains the embedded visible signature with the configured appearance.
        /// </summary>
        private static void SaveSignedPdfs(ResponseDataPKCSBulkSign signResponse)
        {
            if (signResponse.bulkSignItems == null || signResponse.bulkSignItems.Count == 0)
            {
                Console.WriteLine("  No signed items in response.");
                return;
            }

            Console.WriteLine($"  Signed items count: {signResponse.bulkSignItems.Count}");

            if (signResponse.siginedCertificate != null)
            {
                Console.WriteLine($"  Signing Certificate: {signResponse.siginedCertificate.Subject}");
                Console.WriteLine($"  Certificate Issuer: {signResponse.siginedCertificate.IssuerName}");
            }

            if (!Directory.Exists(OUTPUT_FOLDER))
                Directory.CreateDirectory(OUTPUT_FOLDER);

            foreach (BulkSignOutput item in signResponse.bulkSignItems)
            {
                Console.WriteLine($"\n  --- Document ID: {item.id} ---");
                Console.WriteLine($"  Status: {item.status}");

                if (!string.IsNullOrEmpty(item.error))
                {
                    Console.WriteLine($"  [ERROR] {item.error}");
                    continue;
                }

                if (!string.IsNullOrEmpty(item.signedData))
                {
                    // signedData contains the fully signed PDF with embedded signature (base64)
                    byte[] signedPdfBytes = Convert.FromBase64String(item.signedData.Trim());
                    string timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                    string outputPath = Path.Combine(OUTPUT_FOLDER, $"Signed_{item.id}_{timestamp}.pdf");
                    File.WriteAllBytes(outputPath, signedPdfBytes);
                    Console.WriteLine($"  Signed PDF saved: {outputPath}");
                    Console.WriteLine($"  Signed PDF size: {signedPdfBytes.Length} bytes");
                }
            }
        }


        // ================================================================
        //  HELPER METHODS (Token/Certificate listing, HTTP, JSON parsing)
        // ================================================================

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

        private static string SendToEmBridge(string url, string encryptedRequest, string encryptionKeyId)
        {
            try
            {
                // Bypass SSL for localhost testing only - remove in production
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
