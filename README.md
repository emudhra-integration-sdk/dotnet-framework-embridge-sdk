# emBridgeLib .NET Demo

A reference implementation showing how to integrate with **emBridgeLib** — eMudhra's .NET SDK for digitally signing PDF documents using hardware security modules (HSMs) and USB tokens.

## Overview

This console application demonstrates two PDF signing approaches:

| | Flow | Who does what |
|---|---|---|
| **Option 1** | Client-Side Hashing | Client prepares PDF appearance, extracts range stream, computes SHA-256 hash. SDK only encrypts the request and embeds the returned PKCS#7 signature. |
| **Option 2** | SDK-Managed Flow | SDK handles PDF appearance, hashing, and signature embedding. Client provides credentials and appearance settings. |

Both flows communicate with a locally running **emBridge server** that holds the signing key via HSM/USB token.

## Prerequisites

- **[.NET Framework 4.8](https://dotnet.microsoft.com/download/dotnet-framework/net48)** runtime and SDK
- **Visual Studio 2017 or later** (or MSBuild 15+)
- **emBridge server** running locally (provided by eMudhra)
- **emBridgeLib.dll** — the SDK binary (obtained from eMudhra separately)
- A valid **emBridgeLib license file** (`.lic`) from eMudhra
- A connected USB token or HSM with a signing certificate

## Setup

### 1. Get the SDK DLL

Obtain `emBridgeLib.dll` from eMudhra and place it in the `lib\` folder:

```
emBridgeLibDemo/
└── lib/
    └── emBridgeLib.dll    ← place it here
```

### 2. Restore NuGet packages

The demo uses [Newtonsoft.Json](https://www.newtonsoft.com/json). Restore it before building:

```
nuget restore ..\emBridgeLib.sln
```

Or open the solution in Visual Studio — it restores packages automatically.

### 3. Configure App.config

Edit `App.config` and fill in your values:

```xml
<appSettings>
  <!-- Path to your .lic license file from eMudhra -->
  <add key="LicensePath"         value="C:\path\to\your\license.lic"/>

  <!-- Directory where the SDK writes log files -->
  <add key="LogPath"             value="C:\emBridgeDemo\Logs"/>

  <!-- PDF file to sign -->
  <add key="InputPdfPath"        value="C:\emBridgeDemo\sample.pdf"/>

  <!-- Output directory for signed PDFs -->
  <add key="OutputFolder"        value="C:\emBridgeDemo\SignedPdfs"/>

  <!-- Optional: PNG or JPG signature image (leave empty for text-only) -->
  <add key="SignatureImagePath"  value=""/>

  <!-- Passphrase for your USB token / key store -->
  <add key="KeyStorePassphrase"  value=""/>

  <!-- Base URL of your running emBridge server -->
  <add key="EmBridgeBaseUrl"     value="https://localhost.emudhra.com:26769"/>
</appSettings>
```

## Building

```bash
# From the solution root (emBridgeLib\)
"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe" emBridgeLib.sln /p:Configuration=Debug
```

Or open `emBridgeLib.sln` in Visual Studio and build normally.

Output: `emBridgeLibDemo\bin\Debug\emBridgeLibDemo.exe`

## Running

```bash
emBridgeLibDemo\bin\Debug\emBridgeLibDemo.exe
```

The app prompts you to choose a signing flow:

```
=== emBridgeLib Signing Demo ===

Select signing flow:
  1. Client-Side Hashing with Configurable Appearance (Client generates hash)
  2. Normal Flow - SDK Handles Everything (SDK generates hash)

Enter choice (1 or 2):
```

Then follow the on-screen prompts to select a token and certificate.

## Signing Flows

### Option 1 — Client-Side Hashing (`TestHashedPdfSigning.cs`)

Implemented in `TestHashedPdfWithAppearance()`. Steps:

1. Initialize `emBridgeLib` (license validation)
2. List tokens → select one
3. List certificates → select one
4. **Client** creates PDF appearance using iText (`PdfStamper`, `PdfSignatureAppearance`, `PreClose`)
5. **Client** extracts the range stream and computes SHA-256 hash
6. **Client** builds `preSignedData` JSON
7. SDK encrypts: `encPKCSBulkSignHash(preSignedDataJson, clientHashes, ...)`
8. Send encrypted request to emBridge server → receive response
9. SDK decrypts raw PKCS#7: `decPKCSBulkSignRaw(responseData)`
10. **Client** pads and embeds signature at the reserved `/Contents` position
11. Save signed PDF

Use this flow when you need full control over the PDF appearance (custom fonts, layout, iText objects).

### Option 2 — SDK-Managed Flow (`Test.cs`)

Implemented in `Test.Run()`. Steps:

1. Initialize `emBridgeLib`
2. List tokens → select one
3. List certificates → select one
4. Build `PKCSBulkPdfHashSignRequest` with `emBridgeSignerInput` (appearance settings)
5. SDK encrypts: `encPKCSBulkSign(signRequest)`
6. Send to server → receive response
7. SDK decrypts, embeds signature, returns signed PDFs: `decPKCSBulkSign(responseData, encRequest)`
8. Save signed PDF

Use this flow for straightforward integration where the SDK handles appearance and hashing.

## Signature Appearance Options

`emBridgeSignerInput` supports three positioning styles:

```csharp
// 1. Enum-based page + position
new emBridgeSignerInput(pdfBase64, docId, location, reason, signedBy,
    coSign, PageTobeSigned.Last, Coordinates.BottomRight, "", true);

// 2. Specific page numbers (comma-separated)
new emBridgeSignerInput(pdfBase64, docId, location, reason, signedBy,
    coSign, Coordinates.BottomLeft, "1,3,5", "", true);

// 3. Per-page coordinate string: "pageNum-x1,y1,x2,y2;..."
new emBridgeSignerInput(pdfBase64, docId, location, reason, signedBy,
    coSign, "1-225,725,345,785;3-25,100,145,160", "", true);
```

Coordinate reference (PDF points, A4 page ~595×842):

```
TopLeft:      25,725,145,785    TopMiddle:    225,725,345,785    TopRight:    425,725,545,785
CenterLeft:   25,425,145,485    CenterMiddle: 225,425,345,485    CenterRight: 425,425,545,485
BottomLeft:   25,100,145,160    BottomMiddle: 225,100,345,160    BottomRight: 425,100,545,160
```

### Adding a Signature Image

```csharp
byte[] imgBytes = File.ReadAllBytes("signature.png");
signerInput.SetSignatureImage(Convert.ToBase64String(imgBytes), ImagePlacement.CENTER);
```

## Project Structure

```
emBridgeLibDemo/
├── TestHashedPdfSigning.cs   # Option 1: client-side hashing flow (main entry point)
├── Test.cs                   # Option 2: SDK-managed flow
├── Program.cs                # Minimal stub (entry point is TestHashedPdfSigning.Main)
├── App.config                # All configuration — edit this before running
├── emBridgeLibDemo.csproj
├── lib/
│   └── emBridgeLib.dll       # Place SDK DLL here (not committed)
├── .gitignore
├── LICENSE
└── README.md
```

## Notes

- SSL validation is bypassed for localhost testing (`ServicePointManager.ServerCertificateValidationCallback`). Remove this in production.
- Signed PDFs are written to `OutputFolder` with a timestamp suffix: `Signed_{docId}_{yyyyMMdd_HHmmss}.pdf`.
- The license file (`.lic`) is customer-specific and must not be committed to source control.
