import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText
from Crypto.Cipher import DES3
from Crypto.Hash import CMAC
from binascii import unhexlify, hexlify
from datetime import datetime

def adjust_parity(key):
    adjusted = bytearray(key)
    for i in range(len(adjusted)):
        if bin(adjusted[i]).count('1') % 2 == 0:
            adjusted[i] ^= 1
    return bytes(adjusted)

def compute_kcv(key):
    cipher = DES3.new(key, DES3.MODE_ECB)
    return hexlify(cipher.encrypt(b'\x00' * 8))[:6].upper()

def derive_udk(mdk, pan, psn):
    x = pan + psn
    y = x[-16:]
    y_bytes = unhexlify(y)
    yr = bytes(b ^ 0xFF for b in y_bytes)
    cipher = DES3.new(mdk, DES3.MODE_ECB)
    zl = cipher.encrypt(y_bytes)
    zr = cipher.encrypt(yr)
    udk = zl + zr
    udk = adjust_parity(udk)
    return udk

def derive_mastercard_session_key(udk, atc, un):
    atc_bytes = unhexlify(atc)
    un_bytes = unhexlify(un)
    r = atc_bytes + un_bytes + b'\x00\x00'
    r_right = bytes(b ^ 0xFF for b in r)
    cipher = DES3.new(udk, DES3.MODE_ECB)
    left = cipher.encrypt(r)
    right = cipher.encrypt(r_right)
    sk = left + right
    sk = adjust_parity(sk)
    return sk

def generate_ac(session_key, terminal_data, icc_data):
    input_data = unhexlify(terminal_data) + unhexlify(icc_data)
    c = CMAC.new(session_key, ciphermod=DES3)
    c.update(input_data)
    return c.digest()[:8]

def generate_arpc(session_key, ac, response_code):
    response_bytes = response_code.encode('ascii') if isinstance(response_code, str) else unhexlify(response_code)
    response_pad = response_bytes + b'\x00' * (8 - len(response_bytes))
    ac_bytes = unhexlify(ac) if isinstance(ac, str) else ac
    input_data = bytes(a ^ b for a, b in zip(ac_bytes, response_pad))
    cipher = DES3.new(session_key, DES3.MODE_ECB)
    arpc = cipher.encrypt(input_data)
    return arpc

def generate_log(pan):
    mdk = unhexlify('0123456789ABCDEFFEDCBA9876543210')
    params = [
        {'psn': '01', 'atc': '0001', 'un': '30901B6A', 'terminal_data': '0000000050000000000000000356000000000003561302050030901B6A', 'icc_data': '3C00005503A4A082', 'response_code': 'Y3'},
        {'psn': '02', 'atc': '0002', 'un': '30901B6A', 'terminal_data': '0000000157000000000000000356000000000003561305050030901B6A', 'icc_data': '3C00005503A4A082', 'response_code': 'Y3'},
        {'psn': '03', 'atc': '0003', 'un': '30901B6A', 'terminal_data': '0000000100000000000000000356000000000003561509240030901B6A', 'icc_data': '3C00005503A4A082', 'response_code': '00'}
    ]
    
    log = ""
    for p in params:
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        udk = derive_udk(mdk, pan, p['psn'])
        log += f"[{now}]\n EMV Cryptography: UDK derivation finished\n ****************************************\n MDK:\t\t\t0123456789ABCDEFFEDCBA9876543210\n PAN:\t\t\t{pan}\n PAN sequence nr.:\t{p['psn']}\n Derivation option:\tOption A\n Key parity:\t\tRight odd\n ----------------------------------------\n UDK:\t\t\t{hexlify(udk).upper().decode()}\n KCV:\t\t\t{compute_kcv(udk).decode()}\n\n"
        
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        session_key = derive_mastercard_session_key(udk, p['atc'], p['un'])
        log += f"[{now}]\n EMV Cryptography: MasterCard Session key derivation finished\n ****************************************\n UDK:\t\t\t{hexlify(udk).upper().decode()}\n ATC:\t\t\t{p['atc']}\n Unpredictable nr.:\t{p['un']}\n ----------------------------------------\n Session key:\t\t{hexlify(session_key).upper().decode()}\n KCV:\t\t\t{compute_kcv(session_key).decode()}\n\n"
        
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        ac = generate_ac(session_key, p['terminal_data'], p['icc_data'])
        log += f"[{now}]\n EMV Cryptography: AAC generation finished\n ****************************************\n Cryptogram:\t\tCryptogram Version 14\n Session key:\t\t{hexlify(session_key).upper().decode()}\n Terminal data:\t\t{p['terminal_data']}\n ICC data:\t\t{p['icc_data']}\n ----------------------------------------\n AC generated:\t\t{hexlify(ac).upper().decode()}\n\n"
        
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        arpc = generate_arpc(session_key, hexlify(ac).upper().decode(), p['response_code'])
        resp_desc = 'Y3' if p['response_code'] == 'Y3' else '00: Successful approval/completion'
        log += f"[{now}]\n EMV Cryptography: ARPC generation finished\n ****************************************\n ARPC Method:\t\t1\n Response Code:\t\t{resp_desc}\n Session key:\t\t{hexlify(session_key).upper().decode()}\n Transaction Cryptogram:{hexlify(ac).upper().decode()}\n ----------------------------------------\n ARPC generated:\t{hexlify(arpc).upper().decode()}\n\n"
    
    return log

def submit():
    pan = entry.get().strip()
    if len(pan) != 16 or not pan.isdigit():
        output.insert(tk.END, "Invalid PAN: Must be 16 digits.\n")
        return
    output.delete(1.0, tk.END)
    log = generate_log(pan)
    output.insert(tk.END, log)

root = tk.Tk()
root.title("EMV Cryptography Tool")
root.geometry("800x600")
root.configure(bg='#f0f0f0')

style = ttk.Style()
style.theme_use('clam')
style.configure('TLabel', font=('Helvetica', 12), background='#f0f0f0')
style.configure('TButton', font=('Helvetica', 12, 'bold'), padding=10, background='#4CAF50', foreground='white')
style.map('TButton', background=[('active', '#45a049')])
style.configure('TEntry', font=('Helvetica', 12), padding=5)

frame = ttk.Frame(root, padding=20)
frame.pack(fill=tk.BOTH, expand=True)

ttk.Label(frame, text="Enter PAN:").pack(pady=10)
entry = ttk.Entry(frame, width=50)
entry.pack(pady=10)

button = ttk.Button(frame, text="Generate Log", command=submit)
button.pack(pady=20)

output = ScrolledText(frame, wrap=tk.WORD, font=('Courier', 10), bg='#ffffff', fg='#000000', height=20)
output.pack(fill=tk.BOTH, expand=True)

root.mainloop()