"""
    Code for receiver
    Python 3
    Usage: python3 receiver.py <port> <port> <file_to_write_to> <max_win>
    
"""

import socket
import sys
import struct
import time

# Constant Variables:
HEADER_SIZE = 6
MAX_ISN = 65536
MSL = 1.0
LOCALHOST = "127.0.0.1"

# Segments bits for bitwise operations:
FLAG_DATA = 0b000
FLAG_ACK = 0b100
FLAG_SYN = 0b010
FLAG_FIN = 0b001

# Status States:
STATE_CLOSED = 0
STATE_LISTEN = 1
STATE_ESTABLISHED = 2
STATE_TIME_WAIT = 3

# Global Variables:
state = STATE_CLOSED
expected_seq_num = 0
receive_buffer = {}
received_seq_nums = set()
start_time = log_file = file_handle = None
fin_seq_num = None

# Variables for Statistics:
original_data_received = total_data_received = 0
original_segments_received = total_segments_received = 0
corrupted_segments_discarded = duplicate_segments_received = 0
total_acks_sent = duplicate_acks_sent = 0

# Variables for Config:
receiver_port = sender_port = max_win = 0

# Socket variables:
sock = None
time_wait_start = None


def calculate_checksum(data):
    """Uses Internet Checksum to calculate the checksum for a segment"""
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
    """Pack the segment into bytes (big-Endian)"""
    seq_num = seq_num & 0xFFFF
    flags = flags & 0b111

    header = struct.pack('!HHH', seq_num, flags, 0)
    segment = header + data
    # Compute real checksum and repack the header
    checksum = calculate_checksum(segment)
    header = struct.pack('!HHH', seq_num, flags, checksum)

    return header + data


def unpack_segment(data):
    """Unpack the bytes into segments components"""
    if len(data) < HEADER_SIZE:
        return None, None, None, None
    
    seq_num, reserved_flags, checksum = struct.unpack('!HHH', 
                                                      data[:HEADER_SIZE])
    payload = data[HEADER_SIZE:]
    flags = reserved_flags & 0b111

    return seq_num, flags, checksum, payload


def verify_checksum(data):
    """Verify the segment checksum"""
    if len(data) < HEADER_SIZE:
        return False
    
    _, _, received_checksum, _ = unpack_segment(data)
    calculated_checksum = calculate_checksum(data)

    return calculated_checksum == received_checksum

def get_segment_type(flags):
    """Get the segment type for logs"""
    if flags == FLAG_ACK:
        return "ACK"
    elif flags == FLAG_SYN:
        return "SYN"
    elif flags == FLAG_FIN:
        return "FIN"
    else:
        return "DATA"


def log_segment(direction, status, seq_num, flags, payload_len):
    """Log the segment to file"""
    time_elapsed = (time.time() - start_time) * 1000
    seg_type = get_segment_type(flags)
    log_file.write(f"{direction} {status} {time_elapsed:.2f} "
                   f"{seg_type} {seq_num} {payload_len}\n")


def send_ack(seq_num):
    """Send ACK segment"""
    global total_acks_sent
    
    segment_bytes = pack_segment(seq_num, FLAG_ACK, b'')
    sock.sendto(segment_bytes, (LOCALHOST, sender_port))
    log_segment('snd', 'ok', seq_num, FLAG_ACK, 0)
    total_acks_sent += 1


def handle_syn(seq_num):
    """Handle SYN segment"""
    global state, expected_seq_num, original_segments_received
    global total_segments_received, duplicate_acks_sent
    global duplicate_segments_received, received_seq_nums
    
    is_duplicate = seq_num in received_seq_nums
    
    if state == STATE_LISTEN or state == STATE_ESTABLISHED:
        if state == STATE_LISTEN:
            # First SYN
            expected_seq_num = (seq_num + 1) % MAX_ISN
            received_seq_nums.add(seq_num)
            original_segments_received += 1
            state = STATE_ESTABLISHED
        elif not is_duplicate:
            # New SYN while ESTABLISHED
            original_segments_received += 1
            received_seq_nums.add(seq_num)
        else:
            # Duplicate SYN
            duplicate_segments_received += 1
        
        total_segments_received += 1
        send_ack(expected_seq_num)
        
        if is_duplicate:
            duplicate_acks_sent += 1


def handle_data(seq_num, data):
    """Handles the received data"""
    global state, expected_seq_num, receive_buffer, received_seq_nums
    global original_data_received, total_data_received
    global original_segments_received, total_segments_received
    global duplicate_segments_received, duplicate_acks_sent

    if state != STATE_ESTABLISHED:
        return
    
    data_len = len(data)
    is_duplicate = seq_num in received_seq_nums
    
    # Count ALL incoming segments (for total statistics)
    total_segments_received += 1
    total_data_received += data_len
    
    if not is_duplicate:
        if seq_num == expected_seq_num:
            # In order segment, write to file and count as original
            original_segments_received += 1
            original_data_received += data_len
            
            file_handle.write(data)
            
            received_seq_nums.add(seq_num)
            expected_seq_num = (expected_seq_num + data_len) % MAX_ISN
            
            # Check buffer for consecutive segments
            while expected_seq_num in receive_buffer:
                buffered_data = receive_buffer[expected_seq_num]
    
                # Count buffered data when written to file
                original_segments_received += 1
                original_data_received += len(buffered_data)
                
                file_handle.write(buffered_data)
                
                del receive_buffer[expected_seq_num]
                expected_seq_num = (expected_seq_num + 
                                    len(buffered_data)) % MAX_ISN
        else:
            # Buffer out of order segment
            if seq_num not in receive_buffer:
                receive_buffer[seq_num] = data
                received_seq_nums.add(seq_num)

    else:
        # Duplicate DATA segment
        duplicate_segments_received += 1

    send_ack(expected_seq_num)

    if is_duplicate:
        duplicate_acks_sent += 1


def handle_fin(seq_num):
    """Handle a FIN segment for closure"""
    global state, time_wait_start, fin_seq_num, original_segments_received
    global total_segments_received, duplicate_acks_sent
    global duplicate_segments_received, received_seq_nums
    
    is_duplicate = seq_num in received_seq_nums
    
    if state == STATE_ESTABLISHED:
        # First FIN recieved
        fin_seq_num = seq_num
        ack_num = (seq_num + 1) % MAX_ISN
        send_ack(ack_num)
        
        if not is_duplicate:
            original_segments_received += 1
            received_seq_nums.add(seq_num)
        else:
            duplicate_segments_received += 1
            duplicate_acks_sent += 1
        
        total_segments_received += 1

        state = STATE_TIME_WAIT
        time_wait_start = time.time()

    elif state == STATE_TIME_WAIT:
        # Restart timer on duplicate FIN
        if fin_seq_num is not None and seq_num == fin_seq_num:
            ack_num = (seq_num + 1) % MAX_ISN
            send_ack(ack_num)
            duplicate_segments_received += 1
            duplicate_acks_sent += 1
            total_segments_received += 1

            # Restart TIME_WAIT timer
            time_wait_start = time.time()


def handle_segment(data):
    """Logic regarding handling the received segment"""
    global start_time, corrupted_segments_discarded, total_segments_received
    
    seq_num, flags, checksum, payload = unpack_segment(data)
    if seq_num is None:
        return

    # Verify the checksum for the segment
    if not verify_checksum(data):
        log_segment('rcv', 'cor', seq_num, flags, len(payload))
        corrupted_segments_discarded += 1
        total_segments_received += 1
        return

    log_segment('rcv', 'ok', seq_num, flags, len(payload))

    if flags == FLAG_SYN:
        handle_syn(seq_num)
    elif flags == FLAG_FIN:
        handle_fin(seq_num)
    elif flags == FLAG_DATA:
        handle_data(seq_num, payload)


def print_statistics():
    """Writes statistics to the receiver log file"""
    global log_file
    log_file.write(f"Original data received: {original_data_received}\n")
    log_file.write(f"Total data received: {total_data_received}\n")
    log_file.write(f"Original segments received: {original_segments_received}\n")
    log_file.write(f"Total segments received: {total_segments_received}\n")
    log_file.write(f"Corrupted segments discarded: {corrupted_segments_discarded}\n")
    log_file.write(f"Duplicate segments received: {duplicate_segments_received}\n")
    log_file.write(f"Total acks sent: {total_acks_sent}\n")
    log_file.write(f"Duplicate acks sent: {duplicate_acks_sent}\n")


def main():
    """Main function for the receiver.py program"""
    global receiver_port, sender_port, max_win
    global sock, file_handle, start_time, log_file, state, time_wait_start
    
    if len(sys.argv) != 5:
        print("Usage: python3 receiver.py receiver_port sender_port + " \
              "txt_file_received max_win")
        sys.exit(1)
    
    # Recieve all system arguments from user input
    receiver_port = int(sys.argv[1])
    sender_port = int(sys.argv[2])
    filename = sys.argv[3]
    max_win = int(sys.argv[4])
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOCALHOST, receiver_port))

    log_file = open('receiver_log.txt', 'w')
    file_handle = open(filename, 'wb')

    state = STATE_LISTEN
    time_wait_entered = False

    # Recieve data
    while True:
        sock.settimeout(0.001)
        try:
            data, addr = sock.recvfrom(2000)
        except socket.timeout:
            data = None

        if data:
            if start_time is None:
                start_time = time.time()
            handle_segment(data)

        # Check TIME_WAIT expiration
        if state == STATE_TIME_WAIT and time_wait_start is not None:
            elapsed_in_time_wait = time.time() - time_wait_start
            if elapsed_in_time_wait >= 2 * MSL:
                state = STATE_CLOSED
                break
        elif state == STATE_CLOSED:
            break

    print_statistics()
    file_handle.close()
    log_file.close()
    sock.close()


if __name__ == "__main__":
    main()
