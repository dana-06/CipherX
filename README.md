 #  CipherX – Secure Communication Using ChaCha20-Poly1305

##  Project Overview

CipherX is a secure communication system developed to demonstrate how modern cryptographic techniques can protect data during transmission between two communicating clients.

The project implements ChaCha20-Poly1305 Authenticated Encryption with Associated Data (AEAD), combining the ChaCha20 stream cipher for data confidentiality and the Poly1305 message authentication algorithm for data integrity and authenticity.

Two clients, Client A and Client B, communicate through a central broker using TCP sockets. Messages and files are encrypted before transmission, and the receiving client verifies their authenticity before decrypting and accepting the data.

The project also includes an interactive web-based visualization that demonstrates the internal encryption process, communication events, and message transmission workflow.

---

## Project Objectives

- Understand and implement the ChaCha20 stream cipher.
- Implement the Poly1305 message authentication algorithm.
- Combine both algorithms into an authenticated encryption system.
- Establish communication between two clients through a TCP broker.
- Protect transmitted messages and files against unauthorized modification.
- Implement session management, directional keys, nonces, and sequence numbers.
- Detect malformed, incomplete, or incorrectly ordered communication records.
- Visualize the internal cryptographic operations and communication process.
- Evaluate the performance of the custom implementation against a trusted cryptographic library.

---

## Key Features

### 1. ChaCha20 Encryption
- Custom implementation of the ChaCha20 stream cipher.
- Implements the 20-round transformation.
- Includes quarter rounds, column rounds, and diagonal rounds.
- Generates keystream blocks used to encrypt and decrypt data.
- Supports tracing the internal state transformations.

### 2. Poly1305 Authentication
- Custom implementation of the Poly1305 message authentication algorithm.
- Generates a 16-byte authentication tag.
- Verifies message integrity before accepting decrypted data.
- Detects modifications to ciphertext and authenticated metadata.

### 3. Authenticated Encryption (AEAD)
- Integrates ChaCha20 and Poly1305 into one authenticated encryption process.
- Generates a one-time Poly1305 key from the ChaCha20 block function.
- Authenticates ciphertext and Additional Authenticated Data (AAD).
- Rejects messages when authentication verification fails.

### 4. Secure Client-to-Client Communication
- Client A and Client B communicate through a central TCP broker.
- Messages are encrypted before being sent.
- The broker forwards encrypted communication records.
- Each client maintains separate sending and receiving keys.
- Session identifiers and sequence numbers help validate incoming records.

### 5. File Transmission
- Supports sending files between clients.
- Splits files into smaller chunks of 1024 bytes.
- Encrypts and authenticates each chunk independently.
- Uses file metadata to identify filenames and the final chunk.
- Reconstructs the original file at the receiving client.

### 6. Communication Logging
- Records important events throughout the communication process.
- Tracks message reception, forwarding, validation, authentication, and rejection.
- Stores events in JSON format.
- Uses synchronized file access to allow multiple processes to update the same communication log.

### 7. Interactive Web Visualization
- Provides a browser-based interface for understanding the cryptographic process.
- Visualizes ChaCha20 internal state transformations.
- Displays communication events and their statuses.
- Connects the Python implementation with JSON trace files.
- Helps demonstrate how a message moves through the encryption and communication process.

 ### 8. Testing and Error Detection
- Includes cryptographic test vectors.
- Tests valid and invalid communication records.
- Detects incorrect record lengths.
- Handles oversized records.
- Detects incomplete and incorrectly ordered records.
- Tests message authentication and modified data rejection.

### 9. Performance Evaluation
- Measures the execution time of the custom ChaCha20 implementation.
- Measures the execution time of the custom Poly1305 implementation.
- Compares the custom encryption implementation with Python's cryptography library.
- Measures TCP socket transmission and reception performance.
- Stores measurement results in CSV files.

---

##  System Architecture

The system consists of three main components:

Client A (Sender)
- Accepts messages and files from the user.
- Generates the appropriate directional encryption key.
- Encrypts data using ChaCha20-Poly1305.
- Creates communication records and sends them to the broker.

Broker (Server)
- Establishes TCP connections with both clients.
- Receives encrypted communication records.
- Forwards records to the other client.
- Logs communication events without decrypting message contents.

Client B (Receiver)
- Receives encrypted records through the broker.
- Validates session information, sequence numbers, and communication direction.
- Verifies the Poly1305 authentication tag.
- Decrypts authenticated data.
- Displays received messages or reconstructs transferred files.

The same architecture supports communication in the opposite direction.

### Communication Workflow

1. Both clients establish connections with the broker.
2. A communication session is established.
3. The clients derive separate directional keys.
4. The sender creates the message and associated metadata.
5. ChaCha20 encrypts the message.
6. Poly1305 generates an authentication tag.
7. The encrypted record is transmitted to the broker.
8. The broker forwards the record to the receiving client.
9. The receiver validates the communication metadata.
10. The authentication tag is verified.
11. If authentication succeeds, the message is decrypted and accepted.
12. Communication events are recorded for visualization.

---

##  How ChaCha20-Poly1305 Works

The project implements an authenticated encryption process consisting of two main algorithms.

### ChaCha20

ChaCha20 is a stream cipher that generates a pseudorandom keystream using:
- A 256-bit key.
- A 96-bit nonce.
- A 32-bit block counter.

The algorithm performs 20 rounds of mathematical operations involving addition, XOR, and bit rotation (ARX).

The generated keystream is combined with plaintext using XOR to produce ciphertext.

### Poly1305

Poly1305 is a message authentication algorithm that generates a 128-bit authentication tag.

In this project, the one-time authentication key is derived from the first 32 bytes of the ChaCha20 block function output.

The authentication process covers:
- Additional Authenticated Data (AAD).
- Encrypted message data.
- Padding.
- The lengths of AAD and ciphertext.

### Authenticated Decryption

When a message arrives, the receiver recalculates the authentication tag and compares it with the received tag.

- Valid authentication: The ciphertext is decrypted and the plaintext is accepted.
- Failed authentication: The message is rejected.

This ensures that modified or unauthenticated messages are not accepted.

---

##  Project Structure

```text new/
│
├── chacha20_core.py
│   └── ChaCha20 algorithm implementation
│
├── poly1305_core.py
│   └── Poly1305 authentication implementation
│
├── aead_integration.py
│   └── ChaCha20-Poly1305 integration and session handling
│
├── protocol.py
│   └── Communication record creation,
│       encoding, decoding, and validation
│
├── broker.py
│   └── TCP broker server
│
├── client_A.py
│   └── Client A communication and encryption
│
├── client_B.py
│   └── Client B communication and encryption
│
├── event_logger.py
│   └── Communication event logging
│
├── generate_trace.py
│   └── Generates ChaCha20 execution traces
│
├── demo.py
│   └── Automated demonstrations, error testing,
│       and performance measurements
│
├── unit_test.py
│   └── Unit tests
│
├── visualizer/
│   ├── index.html
│   ├── trace.json
│   └── communication_trace.json
│
├── performance_results_complete.csv
├── project_crypto_finals.csv
└── demo_measurements.csv
```
---

##  Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| ChaCha20 | Data encryption |
| Poly1305 | Message authentication |
| TCP Sockets | Client-server communication |
| JSON | Communication records and event logging |
| HTML | Visualization interface |
| CSS | Interface styling |
| JavaScript | Interactive visualization |
| Matplotlib | Performance visualization and analysis |
| Cryptography | Reference implementation for performance comparison |

---

## Installation and Setup

### Prerequisites

- Python 3.10 or later.
- A modern web browser.
- Git (optional).

### 1. Clone the Repository

```bash
git clone YOUR_REPOSITORY_URL
```
### 2. Navigate to the Project Directory

```bash
cd YOUR_PROJECT_FOLDER
```
### 3. Install Dependencies

The project uses Python's cryptography library for reference implementation and performance comparison.

```bash
pip install cryptography
```
The other main Python components use the standard library.

---

## How to Run the Project

### Option 1: Run the Demonstration

Run:

```bash
python demo.py
```
The demonstration script:

1. Executes cryptographic test vectors.
2. Tests end-to-end communication.
3. Simulates different communication errors.
4. Checks whether valid records are accepted and invalid records are rejected.
5. Measures encryption, authentication, and socket transmission performance.

### Option 2: Run the Communication System

Open three separate terminals in the project directory.

**Terminal 1 – Start the Broker**

```bash
python broker.py
```
**Terminal 2 – Start Client A**

```bash
python client_A.py
```
**Terminal 3 – Start Client B**

```bash
python client_B.py
```
Once both clients connect, they can exchange messages and files.

To send a message, select:

```text
m
```
To send a file, select:

```text
f
```
Follow the prompts to enter the message or file name.

### Option 3: Open the Web Visualizer

Navigate to the `visualizer` directory and start a local web server:

```bash
python -m http.server 8000
```
Open the following address in your browser:

```text
http://localhost:8000
```

The visualizer uses the generated JSON trace and communication event files.

---

## Testing and Validation

The project includes several tests to verify the correctness of the encryption algorithms and the reliability of the communication protocol.

### Cryptographic Tests
- ChaCha20 test vectors.
- ChaCha20 block and encryption tests.
- Poly1305 authentication test vectors.
- Poly1305 block-size and key-clamping tests.
- AEAD encryption and decryption tests.
- Modified-data authentication rejection.

### Communication Tests

The end-to-end demonstration tests the following scenarios:

| Test Case | Expected Result |
|---|---|
| Valid communication record | Accepted |
| Record length too long | Rejected |
| Record length too short | Rejected |
| Record exceeding size limit | Rejected |
| Record pieces in incorrect order | Rejected |
| Incomplete record | Rejected |

These tests demonstrate how the system handles malformed or incomplete communication records.

---

##  Performance Evaluation

The project evaluates the performance of its custom cryptographic implementation and compares it with an existing cryptographic library.

The measurements include:
- ChaCha20 encryption execution time.
- Poly1305 authentication execution time.
- Reference ChaCha20-Poly1305 encryption execution time.
- TCP socket writing time.
- TCP socket reading time.

The results are saved in CSV files for further analysis and visualization.

---

## Web-Based Visualization

The project includes an interactive web interface that connects the cryptographic implementation with a visual representation of the communication process.

The visualization uses JSON files generated by the Python components.

Trace files:
- trace.json: Contains the ChaCha20 internal execution trace.
- communication_trace.json: Contains communication events and their statuses.

The visualizer helps demonstrate the relationship between cryptographic operations and the actual transmission of messages between clients.

---

## Security Considerations

The project demonstrates several important security concepts:

- Confidentiality through ChaCha20 encryption.
- Integrity and authenticity through Poly1305 authentication.
- Separate directional keys for communication.
- Nonce and counter management.
- Authentication of associated metadata.
- Session and sequence validation.
- Rejection of invalid or modified records.

Note: This is an educational implementation intended for learning and demonstration. It should not be considered production-ready security software. In particular, production deployment would require secure master-key provisioning, cryptographically secure session establishment, robust nonce lifecycle management, and additional security review.

---

Developed as an academic cryptography project.

---

## 📚 References

- [RFC 8439 – ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439)
- [Python Cryptography Documentation](https://cryptography.io/)

---

CipherX – Understanding Cryptography Through Implementation, Communication, and Visualization.
