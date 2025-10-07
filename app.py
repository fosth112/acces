from flask import Flask, request, jsonify
import urllib3
import requests
import binascii
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import MajorLoginRes_pb2

app = Flask(__name__)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def decode_protobuf(data):
    response = MajorLoginRes_pb2.MajorLoginRes()
    response.ParseFromString(data)
    return response

def encrypt_api(plain_text):
    plain_text = bytes.fromhex(plain_text)
    key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    cipher_text = cipher.encrypt(pad(plain_text, AES.block_size))
    return cipher_text

def guest_token(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {"Host": "100067.connect.garena.com","Content-Type": "application/x-www-form-urlencoded"}
    data = {"uid": uid, "password": password, "response_type": "token","client_type": "2","client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3","client_id": "100067"}
    response = requests.post(url, headers=headers, data=data)
    data = response.json()
    return data.get("access_token")

@app.route("/get_access_token", methods=["GET"])
def get_jwt_token_ind():
    uid = request.args.get("uid")
    password = request.args.get("password")
    if not uid or not password:
        return jsonify({"error": "UID and password are required."}), 400

    access_token = guest_token(uid, password)
    if not access_token:
        return jsonify({"error": "Invalid UID or Password"}), 401
    
    return jsonify({"access_token": access_token})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
