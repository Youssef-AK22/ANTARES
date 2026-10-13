import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
"""ANTARES Metrics Exporter for Prometheus/Grafana"""
from flask import Flask, Response
import psutil, time, threading
from core.database import DB
from core.sniffer import get_stats

app = Flask(__name__)
db = DB()

@app.route('/metrics')
def metrics():
    """Prometheus metrics endpoint"""
    stats = get_stats()
    db_stats = db.get_stats()
    
    cpu = psutil.cpu_percent()
    ram = psutil.virtual_memory().percent
    try:
        with open('/sys/class/thermal/thermal_zone0/temp') as f:
            temp = float(f.read()) / 1000.0
    except: temp = 0
    
    output = f"""# HELP antares_packets_total Total packets captured
# TYPE antares_packets_total counter
antares_packets_total {stats['total_packets']}

# HELP antares_threats_total Total threats detected
# TYPE antares_threats_total counter
antares_threats_total {db_stats['total_threats']}

# HELP antares_high_risk High risk threats
# TYPE antares_high_risk gauge
antares_high_risk {db_stats['high_risk']}

# HELP antares_medium_risk Medium risk threats
# TYPE antares_medium_risk gauge
antares_medium_risk {db_stats['medium_risk']}

# HELP antares_packet_rate Current packets/sec
# TYPE antares_packet_rate gauge
antares_packet_rate {stats['packet_rate']:.1f}

# HELP antares_cpu_percent CPU usage
# TYPE antares_cpu_percent gauge
antares_cpu_percent {cpu}

# HELP antares_ram_percent RAM usage
# TYPE antares_ram_percent gauge
antares_ram_percent {ram}

# HELP antares_temperature CPU temperature
# TYPE antares_temperature gauge
antares_temperature {temp}
"""
    return Response(output, mimetype='text/plain')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=9090, debug=False)
