import socket
import json
from cryptography.fernet import Fernet
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import NameOID
from cryptography import x509

import bleach


def sanitize_input(input_data):
    return bleach.clean(input_data)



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


def get_user_csr_input():
    country = input("Enter your country: ")
    state = input("Enter your state: ")
    city = input("Enter your city: ")
    organization = input("Enter your organization: ")
    common_name = input("Enter your common name: ")

    return {
        "country": country,
        "state": state,
        "city": city,
        "organization": organization,
        "common_name": common_name
    }


# Generate client's private and public key
client_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)
client_public_key = client_private_key.public_key()

# Save the private key
with open("client_private_key.pem", "wb") as f:
    f.write(client_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ))

# Save the public key
with open("client_public_key.pem", "wb") as f:
    f.write(client_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))

def load_public_key(filepath):
    with open(filepath, "rb") as key_file:
        public_key = serialization.load_pem_public_key(
            key_file.read(),
            backend=default_backend()
        )
    return public_key

# Load the key for encryption and decryption
with open('key.key', 'rb') as key_file:
    key = key_file.read()

cipher = Fernet(key)

session_token = None

def get_user_input():
    full_name = sanitize_input(input("Enter your full name: "))
    user_type = sanitize_input(input("Enter your user type (Employee/Visitor): "))
    phone_number = sanitize_input(input("Enter your phone number: "))
    car_plate = sanitize_input(input("Enter your car plate: "))
    password = sanitize_input(input("Enter your password: "))
    country = sanitize_input(input("Enter your country: "))
    state = sanitize_input(input("Enter your state: "))
    city = sanitize_input(input("Enter your city: "))
    organization = sanitize_input(input("Enter your organization: "))
    common_name = sanitize_input(input("Enter your common name: "))

    return {
        "full_name": full_name,
        "user_type": user_type,
        "phone_number": phone_number,
        "car_plate": car_plate,
        "password": password,
        "country": country,
        "state": state,
        "city": city,
        "organization": organization,
        "common_name": common_name
    }

def send_request(action, user_data):
    global session_token
    user_data['action'] = sanitize_input(action)
    if session_token:
        user_data['session_token'] = sanitize_input(session_token)

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", 3000))
    client.send(json.dumps(user_data).encode('utf-8'))

    response = client.recv(1024)
    response_text = response.decode('utf-8')
    print(f"Response received: {sanitize_input(response_text)}")  # Print the raw response for debugging

    try:
        response_data = json.loads(response_text)
    except json.JSONDecodeError:
        response_data = response_text

    if action == 'reserve':
        if isinstance(response_data, dict) and 'data' in response_data:
            decrypted_response = cipher.decrypt(base64.b64decode(response_data['data'])).decode('utf-8')
            print(sanitize_input(decrypted_response))
        else:
            print("Unexpected response format for reservation.")
    elif action == 'pay':
        if isinstance(response_data, dict) and 'data' in response_data:
            print(response_data['data'])
            print("تم الدفع بنجاح")
            signature = response_data.get('signature')
            data = response_data['data']
            if signature and verify_signature(server_public_key, base64.b64decode(signature), data.encode('utf-8')):
                print("التوقيع الرقمي صحيح. البيانات آمنة.")
            else:
                print("التوقيع الرقمي غير صحيح. البيانات قد تكون تالفة.")
        else:
            print("Unexpected response format for payment.")
    else:
        print(response_data)
        if action == 'login' and isinstance(response_data, dict) and response_data.get("status") == "Login successful.":
            session_token = response_data.get("session_token")
            show_reservation_option()
    client.close()







def register_and_create_csr(user_data):
    # إنشاء الحساب
    send_request('register', user_data)

    # إنشاء طلب شهادة رقمية (CSR) باستخدام بيانات المستخدم
    csr = create_csr(client_private_key, user_data)

    # تخزين CSR في ملف
    with open("client_csr.pem", "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

    print("Account created and CSR generated successfully.")




def verify_signature(public_key, signature, data):
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False

def get_login_input():
    full_name = sanitize_input(input("Enter your full name: "))
    password = sanitize_input(input("Enter your password: "))

    return {
        "full_name": full_name,
        "password": password
    }


key = b'mysecretencryptionkey'  # يجب أن يكون هذا المفتاح نفسه في كلا الطرفين
cipher = Fernet(base64.urlsafe_b64encode(key.ljust(32)[:32]))  # التأكد من طول المفتاح ليكون 32 بايت

def get_reservation_input():
    spot_number = sanitize_input(input("Enter the parking spot number: "))
    time = sanitize_input(input("Enter the reservation time: "))

    reservation_data = {
        "spot_number": spot_number,
        "time": time
    }

    encrypted_data = cipher.encrypt(json.dumps(reservation_data).encode('utf-8'))
    encoded_encrypted_data = base64.b64encode(encrypted_data).decode('utf-8')
    return {"encrypted_data": encoded_encrypted_data}


def view_reservations():
    user_data = {"username": input("Enter your username: ")}
    send_request('list_reservations', user_data)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", 3000))
    client.send(json.dumps(user_data).encode('utf-8'))

    response = client.recv(1024)
    reservations = json.loads(response.decode('utf-8'))

    for reservation_id, reservation in reservations.items():
        print(f"Reservation ID: {reservation_id}")
        print(f"Username: {reservation['username']}")
        print(f"Spot Number: {reservation['spot_number']}")
        print(f"Time: {reservation['time']}")
        print("-" * 20)

    client.close()

def show_reservation_option():
    choice = input("Do you want to make a reservation? (yes/no): ").lower()
    if choice == 'yes':
        reservation_data = get_reservation_input()
        send_request('reserve', reservation_data)
    else:
        print("You chose not to make a reservation.")

def send_public_key():
    with open("client_public_key.pem", "rb") as key_file:
        client_public_key = key_file.read()

    data = {
        "action": "exchange_keys",
        "public_key": base64.b64encode(client_public_key).decode('utf-8')
    }
    send_request(data)

# Generate a session key
session_key = Fernet.generate_key()

# Encrypt session key using server's public key
server_public_key = load_public_key("server_public_key.pem")
encrypted_session_key = server_public_key.encrypt(
    session_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

def encrypt_payment_data(payment_data):
    cipher = Fernet(session_key)
    encrypted_data = cipher.encrypt(json.dumps(payment_data).encode('utf-8'))
    return encrypted_data

def send_payment_data():
    payment_data = get_payment_input()

    # تحميل المفتاح العام للسيرفر
    server_public_key = load_public_key("server_public_key.pem")

    # تشفير مفتاح الجلسة باستخدام المفتاح العام للسيرفر
    encrypted_session_key = server_public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    data = {
        "action": "pay",
        "session_token": session_token,
        "encrypted_session_key": base64.b64encode(encrypted_session_key).decode('utf-8'),
        "encrypted_payment_data": base64.b64encode(encrypt_payment_data(payment_data)).decode('utf-8')
    }
    send_request('pay', data)

def get_payment_input():
    reservation_id = sanitize_input(input("Enter reservation ID: "))
    amount = sanitize_input(input("Enter payment amount: "))
    card_number = sanitize_input(input("Enter card number: "))
    expiry_date = sanitize_input(input("Enter expiry date: "))
    cvv = sanitize_input(input("Enter CVV: "))

    payment_data = {
        "reservation_id": reservation_id,
        "amount": amount,
        "card_number": card_number,
        "expiry_date": expiry_date,
        "cvv": cvv
    }

    encrypted_data = cipher.encrypt(json.dumps(payment_data).encode('utf-8'))
    encoded_encrypted_data = base64.b64encode(encrypted_data).decode('utf-8')
    return {"encrypted_data": encoded_encrypted_data}

def show_options():
    action = input("Do you want to 'register', 'login', 'reserve', 'view_reservations', or 'pay'? ").lower()
    if action == "register":
        user_data = get_user_input()
        register_and_create_csr(user_data)  # استخدام الدالة الجديدة لإنشاء الحساب وإنشاء الشهادة الرقمية
    elif action == "login":
        login_data = get_login_input()
        send_request('login', login_data)
    elif action == "reserve":
        if session_token:
            reservation_data = get_reservation_input()
            send_request('reserve', reservation_data)
        else:
            print("You must log in before making a reservation.")
            show_options()
    elif action == "view_reservations":
        view_reservations()
    elif action == "pay":
        if session_token:
            send_payment_data()
        else:
            print("You must log in before making a payment.")
            show_options()
    else:
        print("Invalid action.")



while True:
    show_options()
