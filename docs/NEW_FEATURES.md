# Checkout and image recovery upgrade

## Photo modes and practical receipt scenario

The photo laboratory now has explicit Encrypt photo and Decrypt photo modes, separate original-photo and encrypted-container inputs, and a Decrypt the photo I just encrypted shortcut. Select Decrypt photo to see the recovery controls. Use the same studio keys used during encryption. A .cxbytes container holds the encrypted original; the grayscale noise preview is only a visualization.

For an integrated shop demonstration:

1. Add products to the cart and complete the fictional customer details.
2. Attach a synthetic payment receipt or order-design image (up to 1 MB) at checkout.
3. Place the order. The image is encrypted with server-managed shop keys and stored against that order ID. The order confirmation shows its encryption time.
4. Sign in to Order vault and authenticate/recover the order.
5. Click Decrypt attached receipt / photo. View the restored image and download the original file. Its decryption time is shown.

The administrator route requires login. A keyed MAC binds the encrypted receipt to its order ID, filename and original-byte reference, detecting changes before decryption. Recovery checks a separate keyed reference of the original bytes. These checks do not strengthen the confidentiality of the underlying classical cipher. No receipt is interpreted as automatic proof of payment; financial reconciliation is outside this demo.

The practical purpose is to demonstrate protecting stored customer attachments from casual viewing and restoring them for an authorized workflow. A real shop would need modern authenticated encryption and production access controls. Use a fictional receipt rather than a screenshot containing real account or transaction details.

## Start

Install Python 3.10 or newer. Extract the ZIP, open a terminal inside cipher-x:

```
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. In Order vault, create an administrator password on first use. Keep instance/ private; its keys are needed to recover saved orders. Do not copy an old instance folder over an existing installation without a backup.

## Demonstrate the practical scenario

1. Open the storefront and add products. Adding again increases quantity; Remove deletes a cart line.
2. Enter fictional name, email, phone, street address, city, postal code and country.
3. Choose cash on delivery or test card. The only accepted card is 4242 4242 4242 4242, expiry 12/30, CVV 123. Enter a fictional cardholder name. No payment is made.
4. Place the order. The server validates details and calculates the total from trusted product prices, then encrypts the customer details, payment summary and order lines using the administrator-selected mode.
5. The confirmation displays an order ID, amount and encryption duration.
6. Open Order vault, sign in and recover the order. Show the restored details, integrity result and decryption duration.

Full card numbers and CVVs are discarded before constructing the encrypted order. Only the demo card's last four digits and cardholder are retained. Use synthetic customer details: classical ciphers are not production confidentiality. In particular, standard alphabetic Vigenere does not encrypt digits; transposition only moves them.

## Image demonstration

1. Set the first Vigenere and columnar keys in Cipher studio.
2. Open Image & byte laboratory and choose a PNG/JPG, up to 1 MB.
3. Encrypt bytes. Show the original image beside the grayscale ciphertext visualization. Save the .cxbytes container: the grayscale PNG alone cannot restore the file.
4. Select the downloaded .cxbytes file, keep the same keys, and click Recover container.
5. The recovered image appears and downloads with its original filename and extension. SHA-256 confirms exact bytes. Both total processing duration and cipher-operation duration are displayed.
6. Try a wrong key: recovery is rejected when the hash differs.

Existing v1 containers remain readable; those without filename metadata download as recovered-original.bin. Rename those older downloads to their known original extension. Image previews are decoded and re-encoded PNG thumbnails; the recovered download itself retains the exact original bytes. Preview size is limited. Non-image files still recover but have no image preview.

Image mode uses modulo-256 substitution followed by columnar transposition. This is a separate educational byte variant, not the standard alphabetic Vigenere implementation. The container hash detects accidental errors or wrong keys; it is not authentication against someone who can rewrite the container and its hash.

## Existing analysis to show your teacher

- Text file inputs and encryption/decryption downloads.
- Plaintext, Vigenere-stage and final-ciphertext frequency, entropy and Index of Coincidence comparisons.
- Guided attacks and four-mode comparisons with stated search budgets.
- Separate encryption/decryption benchmarks and PDF/CSV exports.

Transposition preserves single-letter counts, entropy and Index of Coincidence. Therefore hybrid mode cannot claim improved single-letter frequency statistics over its Vigenere stage. It changes order, which can affect attacks using positional structure. Failed bounded attacks do not prove security.

## Suggested next features (not implemented in this upgrade)

1. Order status tracking: placed, processing, dispatched, delivered, with an administrator change history.
2. Downloadable receipt: order ID, products, total, masked payment summary and encryption timing.
3. AES-GCM comparison: compare classical modes against authenticated modern encryption, including tamper rejection. Keep it a separate mode so the assigned hybrid algorithm remains clear.
4. Authenticated image containers: use a keyed MAC or authenticated encryption rather than an editable hash alone.
5. Batch file experiments: several input sizes, repeated runs, mean/median timing and throughput.

## Validation

67 automated tests passed after this upgrade. Coverage includes the original cipher and analysis cases, checkout fields, synthetic card restriction, omission of card number/CVV, image previews, filename restoration, byte-identical recovery and wrong-key rejection. JavaScript syntax also checked with node --check. The integrated receipt test additionally checks authorization, exact recovery, unreadable stored bytes, tamper rejection and invalid-image rejection. Browser visual interaction was not tested in this environment.
