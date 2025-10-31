import os
import socket
import json
import hashlib
from cryptography.fernet import Fernet
import base64
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import utils
from cryptography.exceptions import InvalidSignature
import bleach
import bleach
from sqlalchemy import create_engine, Column, String, Integer, DECIMAL, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from sqlalchemy.sql import text
import bleach
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509 import NameOID
from cryptography import x509
import os
import socket
import json
import hashlib
import base64
import datetime
from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import NameOID
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.exceptions import InvalidSignature
from sqlalchemy import create_engine, Column, String, Integer, DECIMAL, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
import bleach
import mysql.connector



# إعدادات الاتصال بقاعدة البيانات
DATABASE_URL = "mysql+mysqlconnector://root:@127.0.0.1/parking"

db_config = {
    'user': 'root',
    'password': '',
    'host': '127.0.0.1',
    'database': 'parking',
    'raise_on_warnings': True
}

# إعداد قاعدة البيانات
engine = create_engine(DATABASE_URL)
Base = declarative_base()

# تعريف جدول users
class User(Base):
    __tablename__ = 'users'

    username = Column(String(255), primary_key=True)
    user_type = Column(String(50))
    phone_number = Column(String(20))
    car_plate = Column(String(20))
    password_hash = Column(String(64))

# تعريف جدول reservations
class Reservation(Base):
    __tablename__ = 'reservations'

    reservation_id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(255), ForeignKey('users.username'))
    spot_number = Column(String(10))
    time = Column(String(50))

    user = relationship("User", back_populates="reservations")

# تعريف جدول payments
class Payment(Base):
    __tablename__ = 'payments'

    payment_id = Column(Integer, primary_key=True, autoincrement=True)
    reservation_id = Column(Integer, ForeignKey('reservations.reservation_id'))
    amount = Column(DECIMAL(10, 2))
    card_number = Column(String(20))
    expiry_date = Column(String(10))
    cvv = Column(String(4))

    reservation = relationship("Reservation", back_populates="payments")

# تحديث العلاقات بين الجداول
User.reservations = relationship("Reservation", order_by=Reservation.reservation_id, back_populates="user")
Reservation.payments = relationship("Payment", order_by=Payment.payment_id, back_populates="reservation")

# إنشاء الجداول في قاعدة البيانات
Base.metadata.create_all(engine)

# إنشاء جلسة للتفاعل مع قاعدة البيانات
Session = sessionmaker(bind=engine)
session = Session()

# إنشاء اتصال بقاعدة البيانات
def get_db_connection():
    return mysql.connector.connect(**db_config)


# دالة لتحميل المستخدمين من قاعدة البيانات
def load_users():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users")
    users = cursor.fetchall()
    cursor.close()
    connection.close()
    return {user['username']: user for user in users}



def save_user(user):
    connection = get_db_connection()
    cursor = connection.cursor()
    add_user = text("""
        INSERT INTO users (username, user_type, phone_number, car_plate, password_hash)
        VALUES (:username, :user_type, :phone_number, :car_plate, :password_hash)
    """)
    cursor.execute(add_user, user)
    connection.commit()
    cursor.close()
    connection.close()




def save_reservation(reservation):
    connection = get_db_connection()
    cursor = connection.cursor()
    add_reservation = ("INSERT INTO reservations "
                      "(username, spot_number, time) "
                      "VALUES (%s, %s, %s)")
    cursor.execute(add_reservation, (reservation['username'], reservation['spot_number'], reservation['time']))
    connection.commit()
    cursor.close()
    connection.close()
    print("Reservation saved to database.")



def sanitize_input(input_data):
    return bleach.clean(input_data)


# Generate server's private and public key
server_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)
server_public_key = server_private_key.public_key()

# Save the private key
with open("server_private_key.pem", "wb") as f:
    f.write(server_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ))

# Save the public key
with open("server_public_key.pem", "wb") as f:
    f.write(server_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))

# Generate a key for encryption and decryption
if not os.path.exists('key.key'):
    key = Fernet.generate_key()
    with open('key.key', 'wb') as key_file:
        key_file.write(key)
else:
    with open('key.key', 'rb') as key_file:
        key = key_file.read()

cipher = Fernet(key)

# Create a file to store user data if it doesn't exist
if not os.path.exists('users.json'):
    with open('users.json', 'w') as f:
        json.dump({}, f)

# Create a file to store reservations if it doesn't exist
if not os.path.exists('reservations.json'):
    with open('reservations.json', 'w') as f:
        json.dump({}, f)

# Create a file to store payment signatures if it doesn't exist
if not os.path.exists('payment_signatures.json'):
    with open('payment_signatures.json', 'w') as f:
        json.dump([], f)

# Create a file to store reservation signatures if it doesn't exist
if not os.path.exists('reservation_signatures.json'):
    with open('reservation_signatures.json', 'w') as f:
        json.dump([], f)

# Dictionary to store session data
sessions = {}

def load_users():
    with open('users.json', 'r') as f:
        return json.load(f)

def save_users(users):
    with open('users.json', 'w') as f:
        json.dump(users, f, indent=4)

def load_reservations():
    connection = get_db_connection()
    cursor = connection.cursor(dictionary=True)
    cursor.execute("SELECT * FROM reservations")
    reservations = cursor.fetchall()
    cursor.close()
    connection.close()
    return {reservation['reservation_id']: reservation for reservation in reservations}


def save_reservations(reservations):
    with open('reservations.json', 'w') as f:
        json.dump(reservations, f, indent=4)

def load_private_key(filepath):
    with open(filepath, "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=None,
            backend=default_backend()
        )
    return private_key

def load_public_key(filepath):
    with open(filepath, "rb") as key_file:
        public_key = serialization.load_pem_public_key(
            key_file.read(),
            backend=default_backend()
        )
    return public_key

def sign_data(private_key, data):
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature

def save_payment_signature(signature):
    with open('payment_signatures.json', 'r') as f:
        signatures = json.load(f)

    signatures.append(base64.b64encode(signature).decode('utf-8'))

    with open('payment_signatures.json', 'w') as f:
        json.dump(signatures, f, indent=4)

import base64

def save_reservation_signature(signature):
    signatures_file = 'reservation_signatures.json'

    # تحقق من وجود الملف وأنه غير فارغ
    try:
        with open(signatures_file, 'r') as f:
            try:
                signatures = json.load(f)
            except json.JSONDecodeError:
                signatures = []
    except FileNotFoundError:
        signatures = []

    # تحويل التوقيع إلى base64
    signature_base64 = base64.b64encode(signature).decode('utf-8')

    # إضافة التوقيع الجديد إلى القائمة
    signatures.append(signature_base64)

    # حفظ التوقيعات المحدثة إلى الملف
    with open(signatures_file, 'w') as f:
        json.dump(signatures, f, indent=4)
    print("Signature saved successfully.")

# إنشاء مجلد 'certificates' إذا لم يكن موجوداً
if not os.path.exists('certificates'):
    os.makedirs('certificates')


def register(user_data):
    username = sanitize_input(user_data['full_name'])
    if session.query(User).filter_by(username=username).first():
        return "User already exists."

    password_hash = hashlib.sha256(sanitize_input(user_data['password']).encode()).hexdigest()
    user = User(
        username=username,
        user_type=sanitize_input(user_data['user_type']),
        phone_number=sanitize_input(user_data['phone_number']),
        car_plate=sanitize_input(user_data['car_plate']),
        password_hash=password_hash
    )
    session.add(user)
    session.commit()

    print("User registered successfully.")

    # إنشاء شهادة رقمية بعد تسجيل المستخدم
    try:
        csr = create_csr(server_private_key, user_data)
        print("CSR created successfully.")

        # إنشاء كائن issuer
        issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, u"US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"California"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, u"San Francisco"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"My Company"),
            x509.NameAttribute(NameOID.COMMON_NAME, u"mycompany.com"),
        ])

        cert = create_certificate(csr, server_private_key, issuer, 365)
        print("Certificate created successfully.")

        # تخزين الشهادة الموقعة في مجلد 'certificates'
        cert_path = f"certificates/{username}_cert.pem"
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        print(f"Certificate for {username} created successfully and stored at {cert_path}.")

    except Exception as e:
        print(f"Error creating certificate: {e}")

    return "Account created successfully."


def login(user_data):
    username = sanitize_input(user_data['full_name'])
    password_hash = hashlib.sha256(sanitize_input(user_data['password']).encode()).hexdigest()

    user = session.query(User).filter_by(username=username).first()
    if user is None or user.password_hash != password_hash:
        return "Invalid username or password."

    session_token = Fernet.generate_key().decode()
    sessions[sanitize_input(session_token)] = username
    return {"status": "Login successful.", "session_token": session_token}

key = b'mysecretencryptionkey'  # يجب أن يكون هذا المفتاح نفسه في كلا الطرفين
cipher = Fernet(base64.urlsafe_b64encode(key.ljust(32)[:32]))  # التأكد من طول المفتاح ليكون 32 بايت


def handle_reservation(data, session_token):
    if session_token not in sessions:
        return "Session invalid. Please log in."

    decoded_encrypted_data = base64.b64decode(sanitize_input(data))
    decrypted_data = json.loads(cipher.decrypt(decoded_encrypted_data).decode('utf-8'))

    print(f"Decrypted reservation data: {decrypted_data}")

    spot_number = sanitize_input(decrypted_data['spot_number'])
    time = sanitize_input(decrypted_data['time'])

    reservation = {
        "username": sessions[sanitize_input(session_token)],
        "spot_number": spot_number,
        "time": time
    }

    save_reservation(reservation)

    print(f"Reservation saved: {reservation}")

    reservation_signature = sign_data(server_private_key, json.dumps(reservation).encode('utf-8'))
    save_reservation_signature(reservation_signature)

    response = {"status": "Reservation confirmed"}
    encrypted_response = cipher.encrypt(json.dumps(response).encode('utf-8'))
    encoded_encrypted_response = base64.b64encode(encrypted_response).decode('utf-8')
    print(f"Encrypted reservation response: {encoded_encrypted_response}")
    return json.dumps({"data": encoded_encrypted_response})




def list_reservations(username):
    reservations = load_reservations()
    user_reservations = {k: v for k, v in reservations.items() if v['username'] == username}
    return user_reservations

def handle_payment(data, session_token):
    if session_token not in sessions:
        return "Session invalid. Please log in."

    server_private_key = load_private_key("server_private_key.pem")
    encrypted_session_key = base64.b64decode(sanitize_input(data['encrypted_session_key']))
    session_key = server_private_key.decrypt(
        encrypted_session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    cipher = Fernet(session_key)
    encrypted_payment_data = base64.b64decode(sanitize_input(data['encrypted_payment_data']))
    decrypted_payment_data = json.loads(cipher.decrypt(encrypted_payment_data).decode('utf-8'))

    print(f"Decrypted payment data: {decrypted_payment_data}")

    save_payment(decrypted_payment_data)

    payment_signature = sign_data(server_private_key, json.dumps(decrypted_payment_data).encode('utf-8'))
    save_payment_signature(payment_signature)

    response = "Payment processed successfully."
    print("Sending response to client.")
    return response


def create_certificate(csr, ca_private_key, issuer, valid_days):
    try:
        subject = csr.subject
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)  # Ensure issuer is of type x509.Name
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=valid_days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(u"localhost")]), critical=False)
            .sign(ca_private_key, hashes.SHA256())
        )

        print("Creating certificate...")

        with open("client_cert.pem", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

        print("Certificate created and saved to file.")

        return cert
    except Exception as e:
        print(f"Error creating certificate: {e}")
        raise e




def create_csr(private_key, user_data):
    try:
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, user_data['country']),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, user_data['state']),
            x509.NameAttribute(NameOID.LOCALITY_NAME, user_data['city']),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, user_data['organization']),
            x509.NameAttribute(NameOID.COMMON_NAME, user_data['common_name']),
        ])).sign(private_key, hashes.SHA256())
        print("CSR creation successful.")
        return csr
    except Exception as e:
        print(f"Error creating CSR: {e}")
        raise e


def handle_client(client_socket):
    request = client_socket.recv(1024)
    print(f"Request received: {request.decode('utf-8')}")
    data = json.loads(request.decode('utf-8'))

    if data['action'] == 'list_reservations':
        username = data['username']
        response = list_reservations(username)
        print(f"List reservations response: {response}")
        client_socket.send(json.dumps(response).encode('utf-8'))
    elif data['action'] == 'register':
        response = register(data)
        print(f"Register response: {response}")

        # إنشاء شهادة رقمية للمستخدم بعد التسجيل
        if response == "Account created successfully.":
            try:
                csr = create_csr(server_private_key, data)

                # تعريف issuer ككائن x509.Name
                issuer = x509.Name([
                    x509.NameAttribute(NameOID.COUNTRY_NAME, u"US"),
                    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"California"),
                    x509.NameAttribute(NameOID.LOCALITY_NAME, u"San Francisco"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"My Company"),
                    x509.NameAttribute(NameOID.COMMON_NAME, u"mycompany.com"),
                ])

                cert = create_certificate(csr, server_private_key, issuer, 365)

                # تخزين الشهادة الموقعة
                with open(f"{data['full_name']}_cert.pem", "wb") as f:
                    f.write(cert.public_bytes(serialization.Encoding.PEM))
                print(f"Certificate for {data['full_name']} created successfully.")
            except Exception as e:
                print(f"Error creating certificate for {data['full_name']}: {e}")

        client_socket.send(json.dumps(response).encode('utf-8'))
    elif data['action'] == 'login':
        response = login(data)
        print(f"Login response: {response}")
        client_socket.send(json.dumps(response).encode('utf-8'))
    elif data['action'] == 'reserve':
        session_token = data['session_token']
        encrypted_response = handle_reservation(data['encrypted_data'], session_token)
        print(f"Reserve response: {encrypted_response}")
        client_socket.send(encrypted_response.encode('utf-8'))
    elif data['action'] == 'pay':
        session_token = data['session_token']
        response = handle_payment(data, session_token)
        print(f"Payment response: {response}")
        # إرسال التوقيع الرقمي مع الرد
        signature = sign_data(server_private_key, response.encode('utf-8'))
        response_with_signature = {
            'data': response,
            'signature': base64.b64encode(signature).decode('utf-8')
        }
        client_socket.send(json.dumps(response_with_signature).encode('utf-8'))
    else:
        response = "Invalid action."
        print(f"Invalid action response: {response}")
        client_socket.send(json.dumps(response).encode('utf-8'))

    client_socket.close()


server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("0.0.0.0", 3000))
server.listen(5)
print("Server listening on port 3000...")

while True:
    client_socket, addr = server.accept()
    print(f"Accepted connection from {addr}")
    handle_client(client_socket)
