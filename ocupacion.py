import time
import threading
import os
import subprocess
from collections import deque
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from scapy.all import sniff, Dot11

# Config
INTERFACE = "wlp4s0f4u2u1mon"  
TIME_WINDOW = 60     
HOP_INTERVAL = 2     # Segundos por canal, ojo que se puede complicar para 2.4g + 5g
THRESHOLD_FULL = 1000
THRESHOLD_FULL_PERSONAS = 170

CHANNELS = [1, 6, 11, 153, 2, 7, 3, 157, 8, 4, 9, 161, 5, 10, 149]

# PROMEDIOS - NO TOCAR
class ExponentialMovingAverage:
    """Calcula y almacena promedios móviles exponenciales (EMA) a 1, 5 y 15 min."""
    def __init__(self):
        # Factores de suavizado (alpha) para tiempos de respuesta (tau)
        # alpha = 1 - e^(-delta_t / tau)
        # Queremos que la ventana de tiempo para el promedio sea de 1, 5 y 15 minutos.
        # Utilizaremos una simplificación donde la ventana (tau) está dada en segundos.
        # Usamos 60, 300 (5*60), 900 (15*60) segundos como tiempo de vida aproximado.
        
        # El factor de decaimiento real para los load averages de Linux es:
        # 1 min: alpha = e^(-5 / 60) ≈ 0.920
        # 5 min: alpha = e^(-5 / 300) ≈ 0.983
        # 15 min: alpha = e^(-5 / 900) ≈ 0.994
        
        # Para simplificar y simular la carga de Linux (que muestrea cada 5s):
        self.ALPHA_1M = 0.920
        self.ALPHA_5M = 0.983
        self.ALPHA_15M = 0.994
        
        self.avg_1m = 0.0
        self.avg_5m = 0.0
        self.avg_15m = 0.0
        
        self.last_update_time = time.time()

    def update(self, current_value):
        """Actualiza los promedios con el valor actual de paquetes por minuto."""
        
        # Obtenemos la delta de tiempo desde la última actualización
        now = time.time()
        delta_t = now - self.last_update_time
        
        # Solo actualizamos si ha pasado un tiempo considerable (e.g., más de 1 segundo)
        if delta_t < 1.0:
            return
            
        # Para que se parezca más al load average de Linux,
        # deberíamos muestrear a intervalos fijos (e.g., cada 5 segundos).
        # Para este ejemplo, simplificamos usando la tasa de decaimiento fija.

        # La fórmula real para EMA es:
        # EMA_nuevo = (valor * alpha) + (EMA_viejo * (1 - alpha))
        
        self.avg_1m = (current_value * (1 - self.ALPHA_1M)) + (self.avg_1m * self.ALPHA_1M)
        self.avg_5m = (current_value * (1 - self.ALPHA_5M)) + (self.avg_5m * self.ALPHA_5M)
        self.avg_15m = (current_value * (1 - self.ALPHA_15M)) + (self.avg_15m * self.ALPHA_15M)
        
        self.last_update_time = now



# inicio
packet_timestamps = deque()
current_channel_index = 0
occupancy_averages = ExponentialMovingAverage()

app = FastAPI()

def clean_old_packets():
    current_time = time.time()
    while packet_timestamps and packet_timestamps[0] < current_time - TIME_WINDOW:
        packet_timestamps.popleft()

def set_channel(channel):
    try:
        subprocess.run(
            ["iw", "dev", INTERFACE, "set", "channel", str(channel)], 
            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        # según stackoverflow revisa esto si necesitas hacer interfaz con un driver hackeado chafa como el r8192
        # os.system(f"iwconfig {INTERFACE} channel {channel}")
    except Exception as e:
        print(f"[!] No pude cambiar canal {channel}: {e}")

def channel_hopper():
    global current_channel_index
    print(f"[*] Iniciando Channel Hopper en {INTERFACE}...")
    
    while True:
        channel = CHANNELS[current_channel_index]
        # print(f"[debug] Saltando a {channel}")
        set_channel(channel)
        current_channel_index = (current_channel_index + 1) % len(CHANNELS)
        time.sleep(HOP_INTERVAL)

def packet_handler(pkt):
    if pkt.haslayer(Dot11):
        # type 0 = Management Frames
        if pkt.type == 0:
            # Subtypes: 
            # 8 = Beacon (NO)
            # 4 = Probe Request (Si)
            # 0 = Association Request (si)
            if pkt.subtype != 8:
                packet_timestamps.append(time.time())

# el sniffer
def start_sniffer():
    print(f"[*] Iniciando Sniffer en {INTERFACE}...")
    try:
        # Scapy seguirá escuchando aunque el canal cambie "debajo" de él
        sniff(iface=INTERFACE, prn=packet_handler, store=False, monitor=True)
    except Exception as e:
        print(f"[!] Error scapy: {e}")

sniffer_thread = threading.Thread(target=start_sniffer, daemon=True)
sniffer_thread.start()
hopper_thread = threading.Thread(target=channel_hopper, daemon=True)
hopper_thread.start()


# ---------------------------
@app.get("/ocupacion")
def get_ocupacion():
    # calcular paquetes de los ultimos 60 seg
    clean_old_packets()
    packet_count = len(packet_timestamps)
    
    occupancy_averages.update(packet_count)

    occupancy = occupancy_averages.avg_1m / THRESHOLD_FULL
    occupancy = min(occupancy, 1.0)
    
    current_ch = CHANNELS[current_channel_index - 1] 
    
    return {
        "canal_actual": current_ch,
        "instantaneocon1min": {
            "paquetes": packet_count,
            "ocupacion": float(f"{occupancy:.2f}"),
            "personas": int(occupancy*THRESHOLD_FULL_PERSONAS)
        },
        "promedio": {
            "paquetes_1_min": float(f"{occupancy_averages.avg_1m:.2f}"),
            "paquetes_5_min": float(f"{occupancy_averages.avg_5m:.2f}"),
            "paquetes_15_min": float(f"{occupancy_averages.avg_15m:.2f}"),
        },
        "estado": "lleno" if occupancy >= 0.9 else "disponible"
    }


# estaticos e index
app.mount("/", StaticFiles(directory="static",html = True), name="static")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)