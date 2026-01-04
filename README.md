### mpy-mbedtls

MicroPython bindings for ECDSA keys basic functionality and x509 cert/csr utilities.
*Supports both PEM and DER formats*

#### Features:

`mbedtls` module (low level):

   - Generate ECDSA key pair
	
   - Derive public key from private key
	
   - Sign data
    
   - Verify signature

`x509` module:
	
   - Generate a certificate signing request (CSR)
	
   - Parse certificate
	
   - Verify certificate
   
`ecdsa` module (Same as mbedtls but OOP):
   
   - Generate ECDSA key pair
	
   - Derive public key from private key
   
   - Parse private/public key file
	
   - Sign data
    
   - Verify signature
   
   - Sign file 
   
   - Verify file signature
   
   - Export private/public key to file



# Pre Requisites

## Ensure `esp-idf` is installed within your environment. 

To accomplish this, do the following:

1. 

```console
git clone https://github.com/espressif/esp-idf.git
```

2. Change directories to the repo: `cd esp-idf`
3. Install using the `install.sh` script: `./install.sh`
4. Once it's finalized, you can start the environment that runs esp-idf with: `. ./export.sh`

# Building the Firmware with mbedtls

1. Clone the micropython repository:

```console
git clone https://github.com/micropython/micropython.git
```

2. Change directories to the repo: `cd micropython`
3. Ensure submodules have been updated:
```console
git submodule update --init --recursive
```
4. Within your home directory, clone the mbedtls repository
```console
git clone https://github.com/Carglglz/mpy-mbedtls.git
```
5. Move back into the micropyton repo, specifically the `ports/esp32` folder and make a folder for mbedtls: `mkdir mbedtls`
6. Build the firmware:
```console
make BOARD=ESP32_GENERIC USER_C_MODULES=/absolute/path/to/mpy-mbedtls/mbedtls/micropython.cmake FROZEN_MANIFEST=/absolute/path/to/mpy-mbedtls/ports/unix/mainfest.py -j4
```

# Flashing the Firmware

Once the firmware has been built, it'll be located within `micropython/ports/esp32/build-ESP32_GENERIC/`, the `firmware.bin` file is what you'll need.

1. Ensure you have esptool installed on your machine
2. Plug your ESP32 device into your machine and wipe it:
```console
esptool --port /dev/ttyUSB0 erase-flash
```
Note: Ensure you're targeting the proper port here
3. Flash the firmware file to the board:
```console
esptool --port /dev/ttyUSB0 --baud 460800 write-flash 0x1000 /path/to/micropython/ports/esp32/build-ESP32_GENERIC/firmware.bin
```
4. That's it! You should now be able to plug your ESP32 device in and use something like Thonny or Arduino Lab for Micropython to access the console. If you can successfully run: `import mbedtls` without any errors, it's successfully been flashed!

# Examples

Below is an example of how a message can be signed using mbedtls.

```
import mbedtls

curve = 'secp256r1'

priv_key, pub_key = mbedtls.ec_gen_key(curve)

message = b"Test message to sign"

signature = mbedtls.ec_key_sign(priv_key, message)

# Verify signature, returns True if valid
result = mbedtls.ec_key_verify(pub_key, message, signature)

print("Signature valid? ", result)
```
