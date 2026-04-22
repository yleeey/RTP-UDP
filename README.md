# Reliable Transport Protocol over UDP

A Python implementation of a TCP-like reliable data transfer protocol built on top of UDP. This project simulates how transport-layer protocols ensure reliable, ordered delivery over an unreliable network.

## Features

- Reliable data transfer over UDP  
- Sliding window flow control  
- Go-Back-N retransmission  
- Fast retransmit on duplicate ACKs  
- Checksum-based corruption detection  
- Out-of-order packet buffering and reassembly  
- Sequence number wraparound  
- Connection lifecycle management (SYN, FIN, TIME_WAIT)  
- Programmable Loss Channel (PLC) to simulate:
  - Packet loss  
  - Packet corruption  
  - Network unreliability in both directions  
- Detailed logging and performance statistics  

## How It Works

The system consists of two components:

- **Sender**: Reads a file, splits it into segments, and transmits them using a sliding window. Handles retransmissions via timeouts and duplicate ACKs.  
- **Receiver**: Accepts segments, verifies integrity, buffers out-of-order data, and writes in-order data to file while sending ACKs.  

A simulated network layer (PLC) introduces configurable packet loss and corruption to test protocol robustness.

## Usage

### Run Receiver

```bash
python3 receiver.py <receiver_port> <sender_port> <output_file> <max_window_size>
