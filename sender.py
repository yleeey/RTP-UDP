"""
    Code for sender
    Python 3
    Usage: python3 sender.py <port> <port> <file_to_transmit> <max_win> <rto>
    <flp> <rlp> <fcp> <rcp>
  
"""

import sys
import socket
import struct
import time
import random
import threading

# Constant Variables:
MSS = 1000
HEADER_SIZE = 6
MAX_ISN = 65536
LOCALHOST = "127.0.0.1"

# Segments bits for bitwise operations:
FLAG_DATA = 0b000
FLAG_ACK = 0b100
FLAG_SYN = 0b010
FLAG_FIN = 0b001

# Status States:
STATE_CLOSED = 0
STATE_SYN_SENT = 1
STATE_ESTABLISHED = 2
STATE_CLOSING = 3
STATE_FIN_WAIT = 4

# Global Variables:
state = STATE_CLOSED
isn = next_seq_num = send_base = 0
send_buffer = {}
start_time = log_file = None
dup_ack_count = last_ack_received = 0
fin_seq_sent = None            
syn_sent = fin_sent_counted = False

# Variables for Statistics:
original_data_sent = total_data_sent = 0
original_segments_sent = total_segments_sent = 0
timeout_retransmissions = fast_retransmissions = 0
dup_acks_received = corrupted_acks_discarded = 0
fwd_dropped = rev_dropped = fwd_corrupted = rev_corrupted = 0

# Variables for Config:
sender_port = receiver_port = max_win = rto = 0
flp = rlp = fcp = rcp = 0

# Socket & threading variables:
sock = None
buffer_lock = threading.Lock()
timer_lock = threading.Lock()
timer_thread = None
timer_active = False
file = None
file_complete = False


def seq_num_in_range(seq, start, end):
    """Check if sequence number is in range [start, end) with wraparound"""
    start = start % MAX_ISN
    end = end % MAX_ISN
    seq = seq % MAX_ISN

    if start < end:
        return start <= seq < end
    elif start > end:
        return seq >= start or seq < end
    else:
        return False


def seq_distance(seq_from, seq_to):
    """Calculate distance from seq_from to seq_to with wraparound"""
    seq_from = seq_from % MAX_ISN
    seq_to = seq_to % MAX_ISN

    if seq_to >= seq_from:
        return seq_to - seq_from
    else:
        return MAX_ISN - seq_from + seq_to


def calculate_checksum(data):
    """Use Internet Checksum to calculate the checksum for a segment"""
    data_list = bytearray(data)
    data_list[4] = data_list[5] = 0
    total = 0

    # Process data 2 bytes at a time
    for i in range(0, len(data_list), 2):
        word = ((data_list[i] << 8) + 
                (data_list[i + 1] if i + 1 < len(data_list) else 0))
        total += word

    # Add the carries
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return ~total & 0xFFFF


def pack_segment(seq_num, flags, data):
    """Pack the segment into bytes (big-endian)"""
    seq_num = seq_num & 0xFFFF
    flags = flags & 0b111

    header = struct.pack('!HHH', seq_num, flags, 0)
    segment = header + data
    # Compute real checksum and repack the header
    checksum = calculate_checksum(segment)
    header = struct.pack('!HHH', seq_num, flags, checksum)

    return header + data


def unpack_segment(data):
    """Unpack the bytes into segment components"""
    if len(data) < HEADER_SIZE:
        return None, None, None, None

    # Extract the seq_num, reserved+flags and checksum
    seq_num, reserved_flags, checksum = struct.unpack('!HHH', 
                                                      data[:HEADER_SIZE])
    payload = data[HEADER_SIZE:]
    flags = reserved_flags & 0b111

    return seq_num, flags, checksum, payload


def verify_checksum(data):
    """Verify the segments checksum"""
    # Checks a segment is valid (larger than 6 bytes minimum)
    if len(data) < HEADER_SIZE:
        return False

    _, _, received_checksum, _ = unpack_segment(data)
    calculated_checksum = calculate_checksum(data)

    return calculated_checksum == received_checksum


def get_segment_type(flags):
    """Returns the type of segment"""
    if flags == FLAG_ACK:
        return "ACK"
    elif flags == FLAG_SYN:
        return "SYN"
    elif flags == FLAG_FIN:
        return "FIN"
    else:
        return "DATA"


def corrupt_segment(segment_bytes):
    """Corrupts a random bit in the segment (excluding the first 4 bytes)"""
    segment_list = bytearray(segment_bytes)
    if len(segment_list) > 4:
        byte_index = random.randint(4, len(segment_list) - 1)
        bit_index = random.randint(0, 7)

        # Flip a random bit of a random byte
        segment_list[byte_index] ^= (1 << bit_index)

    return bytes(segment_list)


def log_segment(direction, status, seq_num, flags, payload_len):
    """Log the segment to file"""
    time_elapsed = (time.time() - start_time) * 1000
    seg_type = get_segment_type(flags)
    log_file.write(f"{direction} {status} {time_elapsed:.2f} "
                   f"{seg_type} {seq_num} {payload_len}\n")


def handle_ack(data):
    """Handle an ACK received from receiver.py"""
    global state, send_base, last_ack_received, dup_ack_count
    global dup_acks_received, corrupted_acks_discarded, isn, fin_seq_sent

    seq_num, flags, _, payload = unpack_segment(data)
    # Check if ACK is corrupt (discard if so)
    if seq_num is None or not verify_checksum(data):
        if seq_num is not None:
            corrupted_acks_discarded += 1
        return

    ack_num = seq_num

    # Handle based on current state
    if state == STATE_SYN_SENT:
        if flags == FLAG_ACK and ack_num == (isn + 1) % MAX_ISN:
            state = STATE_ESTABLISHED
            send_base = last_ack_received = ack_num

    elif state == STATE_ESTABLISHED or state == STATE_CLOSING:
        with buffer_lock:
            if is_new_ack(ack_num):
                # New ACK receieved, remove ACKed segments from buffer
                remove_acked_segments(ack_num)
                send_base = last_ack_received = ack_num
                dup_ack_count = 0

                # Restart timer if there are still unACKed segments
                if len(send_buffer) > 0:
                    restart_timer()
                else:
                    stop_timer()
            else:
                # Duplicate ACK receieved
                if ack_num == last_ack_received:
                    dup_ack_count += 1
                    dup_acks_received += 1

                    # Fast retransmit on triple duplicate ACK 
                    if dup_ack_count == 3:
                        fast_retransmit()
                        dup_ack_count = 0

    elif state == STATE_FIN_WAIT:
        if flags == FLAG_ACK:
            if fin_seq_sent is None:
                expected_fin_ack = (next_seq_num + 1) % MAX_ISN
            else:
                expected_fin_ack = (fin_seq_sent + 1) % MAX_ISN

            # Connection fully closes
            if ack_num == expected_fin_ack:
                stop_timer()
                state = STATE_CLOSED


def send_segment(seq_num, flags, data, is_new=False):
    """Send a segment through URP protocol (which passes to PLC)"""
    global original_segments_sent, original_data_sent
    global total_segments_sent, total_data_sent
    global syn_sent, fin_sent_counted

    segment_bytes = pack_segment(seq_num, flags, data)
    plc_send_segment(segment_bytes, seq_num, flags, len(data))

    # Update statistics
    if is_new:
        if seq_num not in send_buffer:
            original_segments_sent += 1
            original_data_sent += len(data)
    elif flags == FLAG_SYN:
        if not syn_sent:
            original_segments_sent += 1
            original_data_sent += len(data)
            syn_sent = True
    elif flags == FLAG_FIN:
        if not fin_sent_counted:
            original_segments_sent += 1
            original_data_sent += len(data)
            fin_sent_counted = True

    total_segments_sent += 1
    total_data_sent += len(data)


def is_new_ack(ack_num):
    """Check if the ACK acknowledges new data"""
    dist = seq_distance(last_ack_received, ack_num)
    return dist > 0 and dist < MAX_ISN


def remove_acked_segments(ack_num):
    """Remove ACKed segments from buffer"""
    to_remove = [seq for seq in send_buffer 
                 if seq_num_in_range(seq, send_base, ack_num)]
    for seq in to_remove:
        del send_buffer[seq]


def fast_retransmit():
    """Fast retransmit oldest unACKed segment"""
    global send_buffer, fast_retransmissions, send_base

    if len(send_buffer) > 0:
        # Find segment with min distance from 'send_base'
        oldest_seq = min(send_buffer.keys(), 
                        key=lambda s: seq_distance(send_base, s))
        segment_data = send_buffer[oldest_seq]
        send_segment(oldest_seq, FLAG_DATA, segment_data, is_new=False)
        send_buffer[oldest_seq] = segment_data
        fast_retransmissions += 1


def start_timer():
    """Start retransmission timer"""
    global timer_lock, timer_active, timer_thread
    with timer_lock:
        if not timer_active:
            timer_active = True
            timer_thread = threading.Timer(rto, handle_timeout)
            timer_thread.daemon = True
            timer_thread.start()


def stop_timer():
    """Stop retransmission timer"""
    global timer_lock, timer_active, timer_thread
    with timer_lock:
        if timer_active:
            timer_active = False
            if timer_thread:
                timer_thread.cancel()


def restart_timer():
    """Restart the retransmission timer"""
    stop_timer()
    start_timer()


def handle_timeout():
    """Handle a timeout"""
    global state, send_buffer, timeout_retransmissions, dup_ack_count
    global isn, next_seq_num, timer_active, send_base, fin_seq_sent

    timer_active = False

    if state == STATE_SYN_SENT:
        # Timeout during connection setup (retransmit SYN)
        send_segment(isn, FLAG_SYN, b'', is_new=False)
        timeout_retransmissions += 1
        start_timer()

    elif state == STATE_ESTABLISHED or state == STATE_CLOSING:
        with buffer_lock:
            if len(send_buffer) > 0:
                # Find oldest segment (closest to send_base)
                oldest_seq = min(send_buffer.keys(), 
                                key=lambda s: seq_distance(send_base, s))
                segment_data = send_buffer[oldest_seq]
                send_segment(oldest_seq, FLAG_DATA, segment_data, is_new=False)
                
                send_buffer[oldest_seq] = segment_data
                timeout_retransmissions += 1
                dup_ack_count = 0
                start_timer()

    elif state == STATE_FIN_WAIT:
        # Retransmit the FIN
        if fin_seq_sent is None:
            fin_seq_sent = next_seq_num
        send_segment(fin_seq_sent, FLAG_FIN, b'', is_new=False)
        timeout_retransmissions += 1
        start_timer()


def plc_send_segment(segment_bytes, seq_num, flags, payload_len):
    """PLC layer handles outgoing segments"""
    global fwd_dropped, fwd_corrupted

    # Check for drop
    if random.random() < flp:
        fwd_dropped += 1
        log_segment('snd', 'drp', seq_num, flags, payload_len)
        return

    # Check for corruption
    if random.random() < fcp:
        segment_bytes = corrupt_segment(segment_bytes)
        fwd_corrupted += 1
        log_segment('snd', 'cor', seq_num, flags, payload_len)
    
    else:
        log_segment('snd', 'ok', seq_num, flags, payload_len)

    sock.sendto(segment_bytes, (LOCALHOST, receiver_port))


def plc_receive_ack():
    """PLC layer handles incoming segments"""
    global rev_dropped, rev_corrupted

    # A non blocking recieve with a short timeout
    try:
        sock.settimeout(0.001)
        data, addr = sock.recvfrom(2000)
    except socket.timeout:
        return

    # Unpack for logging
    seq_num, flags, _, _ = unpack_segment(data)
    if seq_num is None:
        return

    # Check for drop
    if random.random() < rlp:
        rev_dropped += 1
        log_segment('rcv', 'drp', seq_num, flags, 0)
        return

    # Check for corruption
    if random.random() < rcp:
        data = corrupt_segment(data)
        rev_corrupted += 1
        log_segment('rcv', 'cor', seq_num, flags, 0)
    else:
        log_segment('rcv', 'ok', seq_num, flags, 0)

    # Pass to URP layer
    handle_ack(data)


def receive_acks():
    """Receive ACKs in background thread"""
    while state != STATE_CLOSED:
        plc_receive_ack()


def connection_setup():
    """Two way handshake connection for sender"""
    global state, isn, next_seq_num, send_base

    state = STATE_SYN_SENT
    isn = random.randint(0, MAX_ISN - 1)
    next_seq_num = send_base = (isn + 1) % MAX_ISN

    # Send SYN segment and start retransmission timer
    send_segment(isn, FLAG_SYN, b'')
    start_timer()

    # Wait for SYN-ACK from receiver
    while state == STATE_SYN_SENT:
        plc_receive_ack()

    stop_timer()


def send_data():
    """Sends data segment from sender to receiver"""
    global state, send_buffer, next_seq_num, file_complete, send_base
    state = STATE_ESTABLISHED
    
    # Start receiver thread
    receiver_thread = threading.Thread(target=receive_acks)
    receiver_thread.daemon = True
    receiver_thread.start()
    
    # Send data segments
    while not file_complete or len(send_buffer) > 0:
        with buffer_lock:
            # Calculate available window space
            window_used = seq_distance(send_base, next_seq_num)
            window_available = max_win - window_used
            
            # Send as much data as the window allows
            sent_this_round = False
            while window_available >= MSS and not file_complete:
                data = file.read(MSS)
                if not data:
                    file_complete = True
                    break
                
                send_segment(next_seq_num, FLAG_DATA, data, is_new=True)
                send_buffer[next_seq_num] = data
                next_seq_num = (next_seq_num + len(data)) % MAX_ISN
                window_available -= len(data)
                sent_this_round = True
                
                if not timer_active:
                    start_timer()
            
        # Yield outside of the lock to allow ACK processing
        if not sent_this_round:
            time.sleep(0.00001)


def connection_teardown():
    """connection closure for sender"""
    global state, next_seq_num, fin_seq_sent

    state = STATE_FIN_WAIT
    fin_seq_sent = next_seq_num

    send_segment(fin_seq_sent, FLAG_FIN, b'', is_new=False)
    start_timer()

    # Wait for state to change to CLOSED (receiver thread will handle the ACK)
    while state == STATE_FIN_WAIT:
        time.sleep(0.0001)

    stop_timer()


def print_statistics():
    """Write the statistics to the log file"""
    global log_file
    log_file.write(f"Original data sent: {original_data_sent}\n")
    log_file.write(f"Total data sent: {total_data_sent}\n")
    log_file.write(f"Original segments sent: {original_segments_sent}\n")
    log_file.write(f"Total segments sent: {total_segments_sent}\n")
    log_file.write(f"Timeout retransmissions: {timeout_retransmissions}\n")
    log_file.write(f"Fast retransmissions: {fast_retransmissions}\n")
    log_file.write(f"Duplicate acks received: {dup_acks_received}\n")
    log_file.write(f"Corrupted acks discarded: {corrupted_acks_discarded}\n")
    log_file.write(f"PLC forward segments dropped: {fwd_dropped}\n")
    log_file.write(f"PLC forward segments corrupted: {fwd_corrupted}\n")
    log_file.write(f"PLC reverse segments dropped: {rev_dropped}\n")
    log_file.write(f"PLC reverse segments corrupted: {rev_corrupted}\n")


def main():
    """Main function for the sender.py program"""
    global sender_port, receiver_port, max_win, rto
    global flp, rlp, fcp, rcp
    global sock, file, start_time, log_file

    random.seed()

    if len(sys.argv) != 10:
        print("Usage: python3 sender.py sender_port receiver_port " +
            "txt_file_to_send max_win rto flp rlp fcp rcp")
        sys.exit(1)

    # Recieve all system arguments from user input
    sender_port = int(sys.argv[1])
    receiver_port = int(sys.argv[2])
    filename = sys.argv[3]
    max_win = int(sys.argv[4])
    rto_ms = int(sys.argv[5])
    rto = rto_ms / 1000.0
    flp = float(sys.argv[6])
    rlp = float(sys.argv[7])
    fcp = float(sys.argv[8])
    rcp = float(sys.argv[9])

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOCALHOST, sender_port))

    log_file = open('sender_log.txt', 'w')
    start_time = time.time()
    file = open(filename, 'rb')

    connection_setup()
    send_data()
    file.close()

    connection_teardown()
    print_statistics()
    log_file.close()
    sock.close()

if __name__ == "__main__":
    main()
