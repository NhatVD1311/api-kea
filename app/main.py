from fastapi import FastAPI, HTTPException, Depends, Request, Form, status
from sqlalchemy.orm import Session
from .models import Base, SQLHost, SQLDHCP4Option, SQLLease4, SessionLocal, engine
from .schemas import HostBase, Host, DHCP4OptionBase, DHCP4Option, Lease4, UserInDB, TokenData, User, mac_to_hex_string
from typing import List, Optional
from fastapi.middleware.cors import CORSMiddleware
import socket, struct, jwt, json, os 
from sqlalchemy import text
from fastapi.responses import RedirectResponse, JSONResponse, HTMLResponse
from fastapi_login.exceptions import InvalidCredentialsException
from datetime import datetime, timedelta
from ldap3 import Server, Connection, ALL
from pathlib import Path
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.exc import OperationalError
import time

app = FastAPI(title='DHCP')
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")

SECRET_KEY = "demo1357"
ALGORITHM = "HS256"
#ACCESS_TOKEN_EXPIRE_MINUTES = 30

origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

fake_users_db = {
    "dhcp": {
        "username": "dhcp",
        "hashed_password": "E8eJ5zeSRweCLqUsaf1",
        "disabled": False,
    },
}

def get_user(db, username: str):
    if username in db:
        user_dict = db[username]
        return UserInDB(**user_dict)
    
def verify_password(plain_password, hashed_password):
    return plain_password == hashed_password

def authenticate_user(fake_db, username: str, password: str):
    user = get_user(fake_db, username)
    if not user:
        return False
    if not verify_password(password, user.hashed_password):
        return False
    return user

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

@app.post("/token")

async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    user = authenticate_user(fake_users_db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    #access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}#, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except jwt.PyJWTError:
        raise credentials_exception
    user = get_user(fake_users_db, username=token_data.username)
    if user is None:
        raise credentials_exception
    return user

async def get_current_active_user(current_user: User = Depends(get_current_user)):
    if current_user.disabled:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user
# Dependency lấy session
def get_db():
    try:
        db = SessionLocal()
        yield db
    except OperationalError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, 
                            detail="Database connection error")
    finally:
        db.close()
# Route lấy tất cả các host
@app.get("/hosts/", response_model=List[Host])
def read_hosts(skip: int = 0, limit: int = 500, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    hosts = db.query(SQLHost).offset(skip).limit(limit).all()
    return [Host.from_orm(host) for host in hosts]

#Route them new host
@app.post("/hosts/", response_model=Host)
def create_host(host: HostBase, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    try:
        # Mac to hex
        dhcp_hex_string = mac_to_hex_string(host.dhcp_identifier)
        ipv4_address = struct.unpack("!I", socket.inet_aton(host.ipv4_address))[0]
        query = text("""
        INSERT INTO hosts (dhcp_identifier, dhcp_identifier_type, dhcp4_subnet_id, ipv4_address, hostname)
        VALUES (UNHEX(REPLACE(:dhcp_identifier, ':', '')), :dhcp_identifier_type, :dhcp4_subnet_id, :ipv4_address, :hostname)
        """)

        result = db.execute(query, {
            "dhcp_identifier": dhcp_hex_string,
            "dhcp_identifier_type": host.dhcp_identifier_type,
            "dhcp4_subnet_id": host.dhcp4_subnet_id,
            "ipv4_address": ipv4_address,
            "hostname": host.hostname or None
        })

        db.commit()

        host_id = db.execute(text("SELECT LAST_INSERT_ID()")).scalar()

        # Truy vấn lại thông tin của host vừa tạo
        new_host = db.query(SQLHost).filter(SQLHost.host_id == host_id).first()

        return Host.from_orm(new_host)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid data: {str(e)}")


# Route xoa host
@app.delete("/hosts/{host_id}")
def delete_host(host_id: int, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    try: 
        db_host = db.query(SQLHost).filter(SQLHost.host_id == host_id).first()
        if db_host is None:
            raise HTTPException(status_code=404, detail="Host not found")
        db.delete(db_host)
        db.commit()
        return {"detail": "Host deleted success"}
    except Exception as e:
        raise HTTPException(status_code=404, detail="Database connect failed")


# Route sua host
@app.put("/hosts/{host_id}", response_model=Host)
def update_host(host_id: int, host: HostBase, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    try:
        db_host = db.query(SQLHost).filter(SQLHost.host_id == host_id).first()
        if not db_host:
            raise HTTPException(status_code=404, detail="Host not found")

        updates = []
        parameters = {"host_id": host_id}

        if host.dhcp_identifier is not None:
            updates.append("dhcp_identifier = UNHEX(REPLACE(:dhcp_identifier, ':', ''))")
            parameters["dhcp_identifier"] = host.dhcp_identifier

        if host.dhcp_identifier_type is not None:
            updates.append("dhcp_identifier_type = :dhcp_identifier_type")
            parameters["dhcp_identifier_type"] = host.dhcp_identifier_type

        if host.dhcp4_subnet_id is not None:
            updates.append("dhcp4_subnet_id = :dhcp4_subnet_id")
            parameters["dhcp4_subnet_id"] = host.dhcp4_subnet_id

        if host.ipv4_address is not None:
            updates.append("ipv4_address = INET_ATON(:ipv4_address)")
            parameters["ipv4_address"] = host.ipv4_address

        if host.hostname is not None:
            updates.append("hostname = :hostname")
            parameters["hostname"] = host.hostname

        if not updates:
            raise HTTPException(status_code=400, detail="No fields provided for update")

        update_query = text(f"""
        UPDATE hosts SET {", ".join(updates)} WHERE host_id = :host_id
        """)
        
        db.execute(update_query, parameters)
        db.commit()

        updated_host = db.query(SQLHost).filter(SQLHost.host_id == host_id).first()

        return Host.from_orm(updated_host)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid data: {str(e)}")

# Route lấy tất cả các DHCP4 options
@app.get("/dhcp4_options/", response_model=List[DHCP4Option])
def read_dhcp4_options(skip: int = 0, limit: int = 100, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    dhcp4s =  db.query(SQLDHCP4Option).offset(skip).limit(limit).all()
    return [DHCP4Option.from_orm_dhcp(dhcp4) for dhcp4 in dhcp4s]

# Route thêm DHCP4new option
@app.post("/dhcp4_options/", response_model=DHCP4Option)
def create_dhcp4_option(option: DHCP4OptionBase, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    try:
        
        query = text("""
        INSERT INTO dhcp4_options (option_id, code, value, space, host_id, scope_id) VALUES (:option_id, :code, INET_ATON(:value), :space, :host_id, :scope_id)
        """)
        db.execute(query, {
            "option_id": option.option_id,
            "code": option.code,
            "value": option.value,
            "space": option.space,
            "host_id": option.host_id,
            "scope_id": option.scope_id
        })

        db.commit()

        new_dhcp = {
            "option_id": option.option_id,
            "code": option.code,
            "value": option.value,
            "space": option.space,
            "host_id": option.host_id,
            "scope_id": option.scope_id
        }

        return DHCP4Option(**new_dhcp)

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid data: {str(e)}")

# Route xóa DHCP4 option
@app.delete("/dhcp4_options/{option_id}")
def delete_dhcp4_option(option_id: int, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    try: 
        db_option = db.query(SQLDHCP4Option).filter(SQLDHCP4Option.option_id == option_id).first()
        if db_option is None:
            raise HTTPException(status_code=404, detail="Option not found")
        db.delete(db_option)
        db.commit()
        return {"detail": "Option deleted success"}
    except Exception as e:
        raise HTTPException(status_code=404, detail="Database connect failed")

# Route sua DHCP4 option
@app.put("/dhcp4_options/{option_id}", response_model=DHCP4Option)
def update_dhcp4_option(option_id: int, option: DHCP4OptionBase, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    try:
        db_option = db.query(SQLDHCP4Option).filter(SQLDHCP4Option.option_id == option_id).first()
        if not db_option:
            raise HTTPException(status_code=404, detail="DHCP4 option not found")

        updates = []
        parameters = {"option_id": option_id}

        if option.scope_id is not None:
            updates.append("scope_id = :scope_id")
            parameters["scope_id"] = option.scope_id

        if option.code is not None:
            updates.append("code = :code")
            parameters["code"] = option.code

        if option.value is not None:
            updates.append("value = INET_ATON(:value)")
            parameters["value"] = option.value

        if option.host_id is not None:
            updates.append("host_id = :host_id")
            parameters["host_id"] = option.host_id

        if option.space is not None:
            updates.append("space = :space")
            parameters["space"] = option.space

        if not updates:
            raise HTTPException(status_code=400, detail="No fields provided for update")

        update_query = text(f"""
        UPDATE dhcp4_options SET {", ".join(updates)} WHERE option_id = :option_id
        """)

        db.execute(update_query, parameters)
        db.commit()

        new_dhcp = {
            "option_id": option.option_id,
            "code": option.code,
            "value": option.value,
            "space": option.space,
            "host_id": option.host_id,
            "scope_id": option.scope_id
        }


        return DHCP4Option(**new_dhcp)

    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid data: {str(e)}")

@app.get("/lease4/", response_model=list[Lease4])
def read_leases(skip: int = 0, limit: int = 500, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    leases = db.query(SQLLease4).offset(skip).limit(limit).all()
    return [Lease4.from_orm(lease) for lease in leases]

config_path = Path("/config/kea-dhcp4.conf")

@app.get("/config")
async def get_config(user: dict = Depends(get_current_user)):
    if not config_path.is_file():
        raise HTTPException(status_code=404, detail="Config file not found")

    try:
        with config_path.open("r") as f:
            config_data = json.load(f)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error reading config file: {e}")

    return config_data

@app.get("/config/subnet4")
async def get_subnet4(user: dict = Depends(get_current_user)):
    if not config_path.is_file():
        raise HTTPException(status_code=404, detail="Config file not found")

    try:
        with config_path.open("r") as f:
            config_data = json.load(f)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error reading config file: {e}")

    subnet4_data = config_data.get("Dhcp4", {}).get("subnet4", [])
    return {"subnet4": subnet4_data}

@app.post("/config/subnet4")
async def add_new_subnet4(new_subnet: dict, user: dict = Depends(get_current_user)):
    if not config_path.is_file():
        raise HTTPException(status_code=404, detail="Config file not found")

    try:
        with config_path.open("r") as f:
            config_data = json.load(f)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error reading config file: {e}")

    dhcp4_config = config_data.get("Dhcp4", {})
    subnet4_data = dhcp4_config.get("subnet4", [])

    if not isinstance(subnet4_data, list):
        raise HTTPException(status_code=400, detail="Invalid subnet4 data format")

    # Append the new subnet to the list
    subnet4_data.append(new_subnet)
    dhcp4_config["subnet4"] = subnet4_data
    config_data["Dhcp4"] = dhcp4_config

    try:
        with config_path.open("w") as f:
            json.dump(config_data, f, indent=4)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error writing config file: {e}")

    return {"detail": "subnet4 updated successfully"}
