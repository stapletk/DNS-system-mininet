#!/usr/bin/env python3
"""Student starter code: implement an iterative DNS resolver."""
from __future__ import annotations

import argparse
import random
import socket
import struct
import sys

from dns_model import DNSMessage, DNSQuestion, DNSRecord

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16}
IN = 1


class DNSError(RuntimeError):
    pass


def fqdn(name: str) -> str:  # -Full Qualified Domain Name
    return name.rstrip(".").lower() + "."


def encode_name(name: str) -> bytes:
    """Encode an uncompressed QNAME. Provided as a starting point.
    Hints:
    fqdn(domain) → appends a “.” at the end of a string. -Full Qualified Domain Name
    int(3).to_bytes() → convert an integer (<255) to a byte
    labels[0].encode() → convert a string to a byte array
    b' '.join([b’5310', b’rocks’]) → create a byte array from a list of byte
    arrays"""

    """validate checks
    • A label cannot be longer than 63 characters.
    • A domain name can have up to 127 labels
    """
    serialised_array = []
    qualifiedName = fqdn(name)
    split_name = qualifiedName.split(".")

    if len(split_name) > 127:
        raise ValueError("Name exceeds 127 labels")

    for label in split_name:
        if len(label) > 63:
            raise ValueError("label exceeds 63 characters")

        length = int(len(label)).to_bytes()
        byte_text = label.encode()
        byte_string = length + byte_text
        serialised_array.append(byte_string)

    serialisedBytes = b''.join(serialised_array)

    return serialisedBytes


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a QNAME from PACKET starting at OFFSET.
    Return the decoded name and the offset of the next byte after the name."""

    """
    NOTES:
    convert byte format back into regular string domain name
    • e.g. b"/x03www/x06example/x03test/x00" -- >www.example.com.
    Idea:
    • start from the offset in {packet} byte array.
    • Then read current position/label, read its length.
    • From that value, read that many characters from current position to get text string.
        • id imagine this uses hint: data[4:7].decode() as you can extract specific amounts of data
    • Then move position forwards, End of first position, mark next position.
    • Keep going until null terminator 0x00 of domain name is reached.
    • join: “.”.join([“www”, “example”, “com”, “”]) to get domain name.
    • Then Return: tuple of the retrieved name and new position of next byte label.
    """

    labels = []
    index = offset

    # Loop until null terminator 0x00 is reached
    while (packet[index] != 0):

        # task 3 -DNS compression pointer 11xxxxxx xxxxxxxx
        # need to check if the first 2 bits are "11" (pointer), if not do regular deocoding!
        # if they are, remaining 14 bits represent the offset.
        # use offset and go to that location.
        # decode name, append to current result --> return to origional position after pointer done.
        # TO do: as packet has 16 bits, read first 2 and check if the first 2 bits are 11 (pointer),
        # then perform a bitmask AND operation with the desired value 11xxx..., if they match, we have a pointer!
        # else, then its not a pointer (compression decode) its just a regular name decode.

        first_byte = packet[index]
        second_byte = packet[index+1]

        # Pointer is True - Compression
        if (first_byte & 0xC0) == 0xC0:
            pointer = ((first_byte & 0x3F) << 8) + second_byte
            # Decode referenced name - name the pointer is pointing to.
            name, _ = decode_name(packet, pointer)
            labels.append(name)
            pointer_retrieval = (fqdn('.'.join(labels)), index+2)
            return pointer_retrieval

        # Pointer is False, Decode Standard DNS Label
        else:
            length = packet[index]
            label_start = index + 1  # start of label's text
            # label's last character (end of text)
            label_end = label_start + length

            # Get Label, decode from: bytes --> string
            text = packet[label_start:label_end].decode()
            labels.append(text)
            index = label_end  # move to next label

    decoded_QName = fqdn(".".join(labels))  # join labels into fqdn
    # return tuple(str, int) # tuple containing: the decoded domain name, new offset after decoding.
    return (decoded_QName, index+1)


def make_query(msg: DNSMessage) -> bytes:
    """Build a standard UDP DNS query with recursion disabled."""
    """
    Notes:
    DNSMessage contains: ID, flags, question.
    so need to get the ID.
    remember recursion disabled!!
    PACKET STRUCTURE:
    header: TRANSACTION_ID, FLAGS, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    question: QNAME, QTYPE, QCLASS
    """

    # variables from dns_model: DNSMessage
    transaction_id = msg.ident
    flags = msg.flags
    qdcount = len(msg.questions)
    ancount = 0
    nscount = 0
    arcount = 0

    # 12-BYTE HEADER
    header = struct.pack("!HHHHHH", transaction_id, flags,
                         qdcount, ancount, nscount, arcount
                         )
    # week 8 presentation note:
    """ DNSMessage(0x033e, 0x0000=HEADERINFO, question=[DNSQuestion(fqdn(“workstation.b80.sandt.lab.”), 1, 1)],
        answer=None, authority=None, additional=None)"""

    # read data in question list using DNSBase class methods. format:("name", Type=int, Class=int)
    qName = encode_name(msg.questions[0].name)
    qType = msg.questions[0].type
    qClass = msg.questions[0].cls
    # convert question to byte format
    question = qName + struct.pack("!HH", qType, qClass)

    # create the completed query & return it
    query = header + question
    return query


def query_server(msg: DNSMessage, timeout: float, server: str) -> bytes:
    """Send one UDP query to SERVER and return the raw response bytes."""
    data = make_query(msg)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)

        # give server 3 attempts to send/query
        for attempt in range(1, 4):
            try:
                sock.sendto(data, (server, 53))
                response, _ = sock.recvfrom(4096)
                return response  # return response only on successful attempt
            except socket.timeout:
                print("Server Timed out on Attempt:", attempt)

    raise TimeoutError("no reply after 3 tries")


def query(server: str, name: str, qtype: int, timeout: float, ident: int = -1) -> DNSMessage:
    """Send ONE query for NAME and QTYPE to SERVER and return the parsed reply.

    Recursion desired is off. If IDENT is -1 a random identifier is used.
    """
    if ident == -1:
        ident = random.randrange(0, 65536)
    msg = DNSMessage(ident=ident, flags=0, questions=[
                     DNSQuestion(fqdn(name), qtype)])

    response = query_server(msg, timeout, server)
    reply = parse_response(response, msg.ident)
    if reply.ident != msg.ident:
        raise DNSError("unexpected DNS response ID")
    return reply


def parse_response_type_helper(packet, offset, sectiontype, rdlength):

    # TYPE A
    if sectiontype == 1:
        # storage format: str (IPv4 address)	e.g. "192.0.2.1"
        # type a = 32 bites --> 4 bytes, so read each digit then convert.
        # bytes to regular integer and add "." separating
        ip_list = []
        num1, num2, num3, num4 = struct.unpack(
            "!BBBB", packet[offset:offset+4])
        ip_list.append(str(num1))
        ip_list.append(str(num2))
        ip_list.append(str(num3))
        ip_list.append(str(num4))
        format_to_ip = ".".join(ip_list)
        rData = format_to_ip

    # TYPE NS
    elif sectiontype == 2:
        # sotrage format: str (domain name)	e.g.."ns1.example.com."
        rData, _ = decode_name(packet, offset)

    # TYPE CNAME
    elif sectiontype == 5:
        # storage format: str (domain name)	e.g. "web.example.com."
        rData, _ = decode_name(packet, offset)

    # TYPE TXT
    elif sectiontype == 16:
        # sotrage format: str (text data)	e.g.b "v=spf1 mx -all"
        text_SIZE = packet[offset]
        rData = packet[offset+1: offset+1+text_SIZE].decode()

    # TYPE MX
    elif sectiontype == 15:
        # sotrage format: tuple[int, str] (priority, server) e.g. (10, "mail.example.com.")
        priority = struct.unpack(
            "!H", packet[offset:offset+2])[0]
        server = decode_name(packet, offset+2)[0]
        rData = (priority, server)

    # store raw bytes
    else:
        rData = packet[offset: offset + rdlength]

    # return rdata field
    return rData


def parse_response(packet: bytes, expected_id: int):
    """TODO: parse header, question, and all resource-record sections.

    Your parser must support compressed names (RFC 1035 section 4.1.4) in
    owner names and NS, CNAME, and MX RDATA. Return a useful representation
    containing answer, authority, and additional records. Use the supplied
    DNSMessage, DNSQuestion, and DNSRecord classes from dns_model.py.
    """

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", packet[:12])

    if tx_id != expected_id:
        raise DNSError("Invalid ID")

    message = DNSMessage(tx_id, flags)
    section_offset = 12

    # -- Question Section Parsing -------------------------------------------------------------- #
    for _ in range(qdcount):
        # get question data
        Name, new_offset = decode_name(packet, section_offset)
        qtype = struct.unpack("!H", packet[new_offset:new_offset+2])[0]
        qclass = struct.unpack("!H", packet[new_offset+2:new_offset+4])[0]

        section_offset = new_offset + 4

        # create question + add to list
        create_question = DNSQuestion(Name, qtype, qclass)
        message.questions.append(create_question)

    # --------- ANSWER PARSING -----------------------------------------------------------------#
    for _ in range(ancount):
        name, new_offset = decode_name(packet, section_offset)
        # read answer data
        answer_type = struct.unpack("!H", packet[new_offset:new_offset+2])[0]
        answer_class = struct.unpack(
            "!H", packet[new_offset+2:new_offset+4])[0]
        answer_TTL = struct.unpack("!I", packet[new_offset+4:new_offset+8])[0]
        answer_RDLENGTH = struct.unpack(
            "!H", packet[new_offset+8:new_offset+10])[0]

        # starting point of rdata after getting reading all type, class, ttl rdlength
        AN_rdata_start = new_offset+10

        answer_RDATA = parse_response_type_helper(
            packet, AN_rdata_start, answer_type, answer_RDLENGTH)

        # create the record
        section_offset = new_offset + 10 + answer_RDLENGTH
        create_record = DNSRecord(
            name, answer_type, answer_RDATA, answer_class, answer_TTL)
        message.answers.append(create_record)

    # --------- AUTHORITY PARSING -----------------------------------------------------------------#
    for _ in range(nscount):
        name, new_offset = decode_name(packet, section_offset)
        # read AUTHOROITY data
        auth_type = struct.unpack("!H", packet[new_offset:new_offset+2])[0]
        auth_class = struct.unpack("!H", packet[new_offset+2:new_offset+4])[0]
        auth_TTL = struct.unpack("!I", packet[new_offset+4:new_offset+8])[0]
        auth_RDLENGTH = struct.unpack(
            "!H", packet[new_offset+8:new_offset+10])[0]

        authority_offset = new_offset+10
        authority_RDATA = parse_response_type_helper(
            packet, authority_offset, auth_type, auth_RDLENGTH)

        # create the record
        section_offset = new_offset + 10 + auth_RDLENGTH
        create_record = DNSRecord(
            name, auth_type, authority_RDATA, auth_class, auth_TTL)
        message.authority.append(create_record)

    # --------- ADDITIONAL PARSING -----------------------------------------------------------------#
    for _ in range(arcount):
        name, new_offset = decode_name(packet, section_offset)
        # read ADDITIONAL data
        additional_type = struct.unpack(
            "!H", packet[new_offset:new_offset+2])[0]
        additional_class = struct.unpack(
            "!H", packet[new_offset+2:new_offset+4])[0]
        additional_TTL = struct.unpack(
            "!I", packet[new_offset+4:new_offset+8])[0]
        additional_RDLENGTH = struct.unpack(
            "!H", packet[new_offset+8:new_offset+10])[0]

        additional_offset = new_offset+10

        additional_RDATA = parse_response_type_helper(
            packet, additional_offset, additional_type, additional_RDLENGTH)

        # create the record
        section_offset = new_offset + 10 + additional_RDLENGTH
        create_record = DNSRecord(
            name, additional_type, additional_RDATA, additional_class, additional_TTL)
        message.additional.append(create_record)

    # ----------------------------------------------------------------------------------------------#
    return message
    # ----------------------------------------------------------------------------------------------#


def resolve_iteratively(name: str, qtype: int, root: str, timeout: float = 2.0,
                        trace: bool = False) -> list[DNSRecord]:
    """TODO: resolve NAME iteratively, starting at the ROOT server.

    Follow referrals using glue A records. Handle timeouts and NXDOMAIN/NODATA responses. Return the list of final answer DNSRecord objects.
    With TRACE, print each query and referral step.
    """
    # start at ROOT --> TLDs --> Second-level Domains --> so on.... until authotitative server reached

    query = query(root, name, qtype, timeout)
    glue = []
    visited = set()
    rcode = query.flags & 0x000F

    # loop through all 4 servers
    for _ in range(4):
        if rcode == 3:
            print(f"{name}, doesn't exist")
        elif (rcode == 0) and (len(query.answers)) == 0:
            print(f"{name} exists, but has no record of the requested type")

    raise NotImplementedError


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    parser.add_argument("type", choices=QTYPE)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--server", metavar="ADDRESS",
                        help="send one query to this server")
    target.add_argument("--root", metavar="ADDRESS",
                        help="resolve iteratively, starting at this root server")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--trace", action="store_true",
                        help="print each resolution step (only with --root)")
    args = parser.parse_args()

    try:
        if args.server:
            response = query(args.server, args.name,
                             QTYPE[args.type], args.timeout)
            print(str(response))
            # rcode is last 4 bits of 16-bit header
            rcode = response.flags & 0x000F
            # if name doesn't exist, reply has response code of 3
            if rcode == 3:
                print(f"{args.name}, doesn't exist")
            elif (rcode == 0) and (len(response.answers)) == 0:
                print(f"{args.name} exists, but has no record of the requested type")
        else:
            records = resolve_iteratively(
                args.name, QTYPE[args.type], args.root, args.timeout, args.trace)
            answer = DNSMessage(0, 0x8000, [DNSQuestion(fqdn(args.name), QTYPE[args.type])],
                                answers=records)
            print(str(answer))

    except DNSError as e:
        print(f"DNS error: {e}")
        return 1
    except socket.timeout:
        print("Query timed out")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
