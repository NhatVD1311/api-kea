from pydantic import BaseModel
from typing import Optional
import socket
import struct
import binascii
def mac_to_hex_string(mac: str) -> str:
    return mac.replace(':', '').upper()

def bytes_to_hex_string(b: bytes) -> str:
    return '0x' + ''.join(f'{byte:02X}' for byte in b)

def hex_string_to_bytes(s: str) -> bytes:
    return bytes.fromhex(s[2:])

def blob_to_ip(blob_value):
    hex_str = binascii.hexlify(blob_value).decode('utf-8')
    ip_str = '.'.join(str(int(hex_str[i:i+2], 16)) for i in range(0, len(hex_str), 2))
    return ip_str

class HostBase(BaseModel):
    dhcp_identifier: str = None
    dhcp_identifier_type: int = None
    dhcp4_subnet_id: int = None
    ipv4_address: str = None
    hostname: Optional[str] = None

    class Config:
        orm_mode = True

class Host(HostBase):
    host_id: int
    @classmethod
    def from_orm(cls, obj):
        if isinstance(obj.dhcp_identifier, bytes):
            dhcp_identifier = ':'.join(format(byte, '02x') for byte in obj.dhcp_identifier)
        else:
            dhcp_identifier = obj.dhcp_identifier

        ipv4_address = socket.inet_ntoa(struct.pack('!I', obj.ipv4_address))
        
        return cls(
            host_id=obj.host_id,
            dhcp_identifier=dhcp_identifier,
            dhcp_identifier_type=obj.dhcp_identifier_type,
            dhcp4_subnet_id=obj.dhcp4_subnet_id,
            ipv4_address=ipv4_address,
            hostname=obj.hostname
        )

class DHCP4OptionBase(BaseModel):
    option_id: int
    code: int = None
    value: str = None
    space: str = None
    host_id: int = None
    scope_id: int = None
    class Config:
        orm_mode = True

class DHCP4Option(DHCP4OptionBase):
    @classmethod
    def from_orm_dhcp(cls, obj):

        hex_str = binascii.hexlify(obj.value).decode('utf-8')
        ip_address = bytes.fromhex(hex_str).decode('utf-8')
        ipv4_address = socket.inet_ntoa(struct.pack('!I', int(ip_address)))
        return cls(
            option_id=obj.option_id,
            code=obj.code,
            value=ipv4_address,
            space=obj.space,
            host_id=obj.host_id,
            scope_id=obj.scope_id
        )

class Lease4Base(BaseModel):
    address: Optional[str]
    hwaddr: Optional[bytes]
    valid_lifetime: Optional[int]
    expire: Optional[str]
    subnet_id: Optional[int]
    hostname: Optional[str]

class Lease4(Lease4Base):
    @classmethod
    def from_orm(cls, obj):
        if isinstance(obj.hwaddr, bytes):
            hwaddr = ':'.join(format(byte, '02x') for byte in obj.hwaddr)
        else:
            hwaddr = obj.hwaddr

        ipv4_address = socket.inet_ntoa(struct.pack('!I', obj.address))

        return cls(
            address = ipv4_address,
            hwaddr = hwaddr,
            valid_lifetime = obj.valid_lifetime,
            expire = obj.expire.strftime("%Y-%m-%d %H:%M:%S"),
            subnet_id = obj.subnet_id,
            hostname = obj.hostname
        )

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

class User(BaseModel):
    username: str
    disabled: Optional[bool] = None

class UserInDB(User):
    hashed_password: str
