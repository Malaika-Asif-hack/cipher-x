# Local OCR runtime

The working OCR executable is Tesseract 5.5.3.20260724 from the Windows distribution linked by UB Mannheim:
https://github.com/UB-Mannheim/tesseract/wiki

Installer source:
https://github.com/tesseract-ocr/tesseract/releases/download/5.5.3/tesseract-ocr-w64-setup-5.5.3.20260724.exe

The downloaded installer SHA-256 is `BEE9E3434BD94FD65387D9BE28CD467A41F61B1275383B55B0F59A1331270AE4`. It was extracted into a dedicated project tools directory, without changing a system installation.

English model source:
https://github.com/tesseract-ocr/tessdata_fast/blob/main/eng.traineddata

The submission provides reproducible OCR setup rather than redistributing the native installer/runtime. Tesseract can alternatively be installed independently; set `CIPHERX_TESSERACT` to its executable. Upstream source, attribution and license are in the upstream distribution. Python dependencies remain third-party libraries installed from the pinned requirements.
