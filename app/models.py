from sqlalchemy import Column, Integer, String, VARBINARY, create_engine, TIMESTAMP
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship, sessionmaker
import urllib.parse

Base = declarative_base()
password = "~Ob8Fd4.[u8t3{k"
encoded_password = urllib.parse.quote_plus(password)

class SQLHost(Base):
    __tablename__ = 'hosts'

    host_id = Column(Integer, primary_key=True, index=True, unique=True)
    dhcp_identifier = Column(VARBINARY(128), nullable=False)
    dhcp_identifier_type = Column(Integer, nullable=False)
    dhcp4_subnet_id = Column(Integer, nullable=True)
    ipv4_address = Column(VARBINARY(16), nullable=True)
    hostname = Column(String(255), nullable=True)


class SQLDHCP4Option(Base):
    __tablename__ = 'dhcp4_options'

    option_id = Column(Integer, primary_key=True, index=True)
    code = Column(Integer, nullable=False)
    value = Column(VARBINARY(16), nullable=True)
    space = Column(VARBINARY(255), nullable=False)
    host_id = Column(Integer, nullable=False)
    scope_id = Column(Integer, nullable=False)

class SQLLease4(Base):
    __tablename__ = "lease4"

    address = Column(Integer, primary_key=True, nullable=False, unique=True)
    hwaddr = Column(VARBINARY(20), nullable=True)
    valid_lifetime = Column(Integer, nullable=True)
    expire = Column(TIMESTAMP, nullable=True)
    subnet_id = Column(Integer, nullable=True)
    hostname = Column(String(255), nullable=True)

SQLALCHEMY_DATABASE_URL = f"mysql+mysqlconnector://app_kea_dhcp:{encoded_password}@10.2.31.77/kea_dhcp"
engine = create_engine(SQLALCHEMY_DATABASE_URL, pool_size=10, max_overflow=20, pool_recycle=1800, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base.metadata.create_all(bind=engine)
