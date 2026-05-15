# José Antonio Castro Mariscal
# Proyecto Final
#
# Título del proyecto:
# Sistema concurrente de análisis de logs con productor-consumidor,

# multihilos, multiprocesamiento y métricas de desempeño.
#
# Descripción general:
# Este programa simula un problema real: el procesamiento de grandes volúmenes
# de registros (logs) de un sistema. Este tipo de problema aparece en
# monitoreo de servidores, ciberseguridad, plataformas web y análisis de eventos.
#
# El proyecto incluye:
# 1. Generación de datos de prueba (logs).
# 2. Versión secuencial para procesar todos los logs.
# 3. Versión concurrente con hilos usando modelo productor-consumidor.
# 4. Sincronización con Lock y comunicación con Queue.
# 5. Versión paralela con múltiples procesos para comparar rendimiento.
# 6. Métricas de tiempo y cálculo de speedup.
#
# Temas de Programación Paralela y Concurrente aplicados:
# - Hilos y multihilos
# - Sincronización
# - Comunicación entre tareas
# - Productor-consumidor
# - Multiprocesamiento
# - Comparación secuencial vs concurrente/paralela
# - Métricas de desempeño


from __future__ import annotations

import hashlib
import math
import multiprocessing as mp
import queue
import random
import threading
import time
from pathlib import Path
from collections import Counter, defaultdict
from dataclasses import dataclass


# -------------------------------------------------------------------
# CONFIGURACIÓN DEL PROBLEMA
# -------------------------------------------------------------------
# Estos valores pueden ajustarse para hacer las pruebas más ligeras
# o más pesadas, dependiendo del equipo donde se ejecute el programa.
NUM_LOGS = 12000
THREAD_CONFIGS = [1, 2, 4, 8]
PROCESS_WORKERS = 4
QUEUE_MAXSIZE = 1000
CPU_COST = 180


# -------------------------------------------------------------------
# ESTRUCTURA DE DATOS
# -------------------------------------------------------------------
# Usamos una clase simple para representar cada evento del sistema.
# Esto hace el código más claro y más cercano a un caso real.
@dataclass
class LogEvent:
    timestamp: int
    server_id: int
    level: str
    endpoint: str
    response_time_ms: int
    bytes_sent: int
    user_id: int
    success: bool


# -------------------------------------------------------------------
# GENERACIÓN DE DATOS
# -------------------------------------------------------------------
# Esta función genera logs sintéticos. En un caso real, podrían venir
# de archivos, sockets, sensores o una API.
def generate_logs(num_logs: int) -> list[LogEvent]:
    random.seed(42)

    levels = ["INFO", "WARN", "ERROR"]
    endpoints = [
        "/login",
        "/logout",
        "/products",
        "/checkout",
        "/search",
        "/profile",
        "/orders",
        "/admin",
    ]

    logs = []
    base_timestamp = 1700000000

    for i in range(num_logs):
        level = random.choices(
            population=levels,
            weights=[0.72, 0.18, 0.10],
            k=1,
        )[0]

        response_time = max(1, int(random.gauss(220, 90)))
        if level == "ERROR":
            response_time += random.randint(150, 500)

        endpoint = random.choice(endpoints)
        success = level != "ERROR"

        logs.append(
            LogEvent(
                timestamp=base_timestamp + i,
                server_id=random.randint(1, 8),
                level=level,
                endpoint=endpoint,
                response_time_ms=response_time,
                bytes_sent=random.randint(500, 9000),
                user_id=random.randint(1000, 5000),
                success=success,
            )
        )

    return logs


# -------------------------------------------------------------------
# CARGA DE TRABAJO CPU-BOUND
# -------------------------------------------------------------------
# Esta función simula trabajo computacional costoso por cada log.
# Se usa para que la comparación secuencial/concurrente/paralela
# tenga sentido en términos de rendimiento.
#
# Se calcula un hash muchas veces y se obtiene un valor numérico.
# Esto representa una tarea realista tipo:
# - fingerprint de eventos
# - scoring de anomalías
# - análisis de seguridad
def expensive_security_score(log: LogEvent, cpu_cost: int = CPU_COST) -> int:
    payload = (
        f"{log.timestamp}|{log.server_id}|{log.level}|{log.endpoint}|"
        f"{log.response_time_ms}|{log.bytes_sent}|{log.user_id}|{log.success}"
    ).encode("utf-8")

    digest = payload
    for _ in range(cpu_cost):
        digest = hashlib.sha256(digest).digest()

    # Convertimos una parte del hash a entero para simular un "score".
    return int.from_bytes(digest[:4], "big")


# -------------------------------------------------------------------
# ANÁLISIS DE UN SOLO LOG
# -------------------------------------------------------------------
# Esta función concentra la lógica de negocio.
# Decide si un evento es sospechoso, lento, error, etc.
def analyze_log(log: LogEvent) -> dict:
    score = expensive_security_score(log)

    suspicious = (
        score % 17 == 0
        or log.response_time_ms > 600
        or (log.level == "ERROR" and score % 5 == 0)
    )

    return {
        "total": 1,
        "errors": 1 if log.level == "ERROR" else 0,
        "warnings": 1 if log.level == "WARN" else 0,
        "success": 1 if log.success else 0,
        "suspicious": 1 if suspicious else 0,
        "total_response_time": log.response_time_ms,
        "high_latency": 1 if log.response_time_ms > 450 else 0,
        "bytes_sent": log.bytes_sent,
        "endpoint": log.endpoint,
        "server_id": log.server_id,
    }


# -------------------------------------------------------------------
# REDUCCIÓN / AGREGACIÓN DE RESULTADOS
# -------------------------------------------------------------------
# Esta función combina los resultados parciales de muchos logs.
# Es una operación clásica de reducción en cómputo paralelo.
def merge_metrics(global_metrics: dict, partial: dict) -> None:
    global_metrics["total"] += partial["total"]
    global_metrics["errors"] += partial["errors"]
    global_metrics["warnings"] += partial["warnings"]
    global_metrics["success"] += partial["success"]
    global_metrics["suspicious"] += partial["suspicious"]
    global_metrics["total_response_time"] += partial["total_response_time"]
    global_metrics["high_latency"] += partial["high_latency"]
    global_metrics["bytes_sent"] += partial["bytes_sent"]
    global_metrics["endpoint_counter"][partial["endpoint"]] += 1
    global_metrics["server_counter"][partial["server_id"]] += 1


def create_empty_metrics() -> dict:
    return {
        "total": 0,
        "errors": 0,
        "warnings": 0,
        "success": 0,
        "suspicious": 0,
        "total_response_time": 0,
        "high_latency": 0,
        "bytes_sent": 0,
        "endpoint_counter": Counter(),
        "server_counter": Counter(),
    }


def finalize_metrics(metrics: dict) -> dict:
    total = max(1, metrics["total"])

    return {
        "total_logs": metrics["total"],
        "errors": metrics["errors"],
        "warnings": metrics["warnings"],
        "success": metrics["success"],
        "suspicious": metrics["suspicious"],
        "avg_response_time_ms": metrics["total_response_time"] / total,
        "high_latency_events": metrics["high_latency"],
        "total_bytes_sent": metrics["bytes_sent"],
        "top_3_endpoints": metrics["endpoint_counter"].most_common(3),
        "requests_per_server": dict(sorted(metrics["server_counter"].items())),
    }


# -------------------------------------------------------------------
# VERSIÓN SECUENCIAL
# -------------------------------------------------------------------
# Esta es la referencia base para comparar el desempeño.
# Aquí no se usan ni hilos ni procesos.
def sequential_processing(logs: list[LogEvent]) -> tuple[dict, float]:
    start = time.perf_counter()

    metrics = create_empty_metrics()
    for log in logs:
        partial = analyze_log(log)
        merge_metrics(metrics, partial)

    elapsed = time.perf_counter() - start
    return finalize_metrics(metrics), elapsed


# -------------------------------------------------------------------
# VERSIÓN CONCURRENTE CON HILOS
# -------------------------------------------------------------------
# Modelo aplicado:
# Productor-consumidor.
#
# - Un hilo productor coloca logs en una cola compartida.
# - Varios hilos consumidores procesan logs en paralelo.
# - La cola (Queue) sincroniza el acceso y permite comunicación segura.
# - Un Lock protege la sección crítica al actualizar estadísticas globales.
#
# Esto demuestra:
# - Hilos
# - Sincronización
# - Comunicación mediante colas
# - Sección crítica protegida con mutex
def threaded_processing(logs: list[LogEvent], num_workers: int) -> tuple[dict, float]:
    start = time.perf_counter()

    task_queue: queue.Queue = queue.Queue(maxsize=QUEUE_MAXSIZE)
    metrics = create_empty_metrics()

    # Lock para proteger la estructura compartida de métricas.
    metrics_lock = threading.Lock()

    # Objeto centinela para indicar a los consumidores que ya no hay trabajo.
    sentinel = object()

    def producer() -> None:
        # El productor envía cada log a la cola.
        for log in logs:
            task_queue.put(log)

        # Después de enviar todos los trabajos, manda una señal de fin para cada consumidor.
        for _ in range(num_workers):
            task_queue.put(sentinel)

    def consumer(worker_id: int) -> None:
        # Cada consumidor toma tareas de la cola hasta recibir el centinela.
        local_count = 0

        while True:
            item = task_queue.get()

            if item is sentinel:
                task_queue.task_done()
                break

            partial = analyze_log(item)

            # Sección crítica:
            # solo un hilo a la vez puede modificar las métricas globales.
            with metrics_lock:
                merge_metrics(metrics, partial)

            local_count += 1
            task_queue.task_done()

        # Mensaje simple para observar actividad de hilos.
        print(f"[Hilo {worker_id}] procesó {local_count} logs")

    producer_thread = threading.Thread(target=producer, name="Producer")
    consumer_threads = [
        threading.Thread(target=consumer, args=(i + 1,), name=f"Consumer-{i+1}")
        for i in range(num_workers)
    ]

    producer_thread.start()
    for thread in consumer_threads:
        thread.start()

    producer_thread.join()
    task_queue.join()

    for thread in consumer_threads:
        thread.join()

    elapsed = time.perf_counter() - start
    return finalize_metrics(metrics), elapsed


# -------------------------------------------------------------------
# APOYO PARA MULTIPROCESAMIENTO
# -------------------------------------------------------------------
# Para multiprocessing, cada proceso trabaja sobre un bloque de datos independiente. 
def process_chunk(chunk: list[LogEvent]) -> dict:
    local_metrics = create_empty_metrics()

    for log in chunk:
        partial = analyze_log(log)
        merge_metrics(local_metrics, partial)

    return local_metrics


def split_into_chunks(data: list[LogEvent], chunks: int) -> list[list[LogEvent]]:
    if chunks <= 0:
        return [data]

    chunk_size = math.ceil(len(data) / chunks)
    return [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]


# -------------------------------------------------------------------
# VERSIÓN PARALELA CON PROCESOS
# -------------------------------------------------------------------
# Aquí se usan múltiples procesos.
#
# Conceptos demostrados:
# - Paralelismo real en CPU-bound
# - Comunicación de resultados entre procesos
# - Reducción final en el proceso principal
def multiprocess_processing(logs: list[LogEvent], num_workers: int) -> tuple[dict, float]:
    start = time.perf_counter()

    chunks = split_into_chunks(logs, num_workers)

    with mp.Pool(processes=num_workers) as pool:
        partial_results = pool.map(process_chunk, chunks)

    metrics = create_empty_metrics()
    for partial_metrics in partial_results:
        metrics["total"] += partial_metrics["total"]
        metrics["errors"] += partial_metrics["errors"]
        metrics["warnings"] += partial_metrics["warnings"]
        metrics["success"] += partial_metrics["success"]
        metrics["suspicious"] += partial_metrics["suspicious"]
        metrics["total_response_time"] += partial_metrics["total_response_time"]
        metrics["high_latency"] += partial_metrics["high_latency"]
        metrics["bytes_sent"] += partial_metrics["bytes_sent"]
        metrics["endpoint_counter"].update(partial_metrics["endpoint_counter"])
        metrics["server_counter"].update(partial_metrics["server_counter"])

    elapsed = time.perf_counter() - start
    return finalize_metrics(metrics), elapsed


# -------------------------------------------------------------------
# IMPRESIÓN DE RESULTADOS
# -------------------------------------------------------------------
# Mostramos los resultados de forma clara para que sirvan como evidencia del experimento y de las métricas pedidas.
def print_metrics(title: str, metrics: dict, elapsed: float) -> None:
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)
    print(f"Total de logs analizados:     {metrics['total_logs']}")
    print(f"Errores detectados:           {metrics['errors']}")
    print(f"Advertencias detectadas:      {metrics['warnings']}")
    print(f"Eventos exitosos:             {metrics['success']}")
    print(f"Eventos sospechosos:          {metrics['suspicious']}")
    print(f"Eventos con alta latencia:    {metrics['high_latency_events']}")
    print(f"Tiempo promedio respuesta:    {metrics['avg_response_time_ms']:.2f} ms")
    print(f"Bytes totales enviados:       {metrics['total_bytes_sent']}")
    print(f"Top 3 endpoints:              {metrics['top_3_endpoints']}")
    print(f"Peticiones por servidor:      {metrics['requests_per_server']}")
    print(f"Tiempo de ejecución:          {elapsed:.4f} segundos")


def print_comparison(sequential_time: float, threaded_time: float, process_time: float) -> None:
    threaded_speedup = sequential_time / threaded_time if threaded_time > 0 else 0
    process_speedup = sequential_time / process_time if process_time > 0 else 0

    print("\n" + "=" * 70)
    print("COMPARACIÓN DE DESEMPEÑO")
    print("=" * 70)
    print(f"Tiempo secuencial:            {sequential_time:.4f} s")
    print(f"Tiempo con hilos:             {threaded_time:.4f} s")
    print(f"Tiempo con procesos:          {process_time:.4f} s")
    print(f"Speedup hilos:                {threaded_speedup:.4f}x")
    print(f"Speedup procesos:             {process_speedup:.4f}x")

    if threaded_time < sequential_time:
        print("Resultado hilos:              mejora respecto a la versión secuencial")
    else:
        print("Resultado hilos:              no mejora; posible efecto del GIL/costo de sincronización")

    if process_time < sequential_time:
        print("Resultado procesos:           mejora respecto a la versión secuencial")
    else:
        print("Resultado procesos:           no mejora; posible overhead de IPC o tamaño de prueba pequeño")


def build_comparative_rows(
    sequential_time: float,
    thread_results: list[dict],
    process_time: float,
    process_workers: int,
) -> list[dict]:
    rows = [
        {
            "version": "Secuencial",
            "workers": 1,
            "time": sequential_time,
            "speedup": 1.0,
        }
    ]

    for result in thread_results:
        rows.append(
            {
                "version": "Hilos",
                "workers": result["workers"],
                "time": result["time"],
                "speedup": sequential_time / result["time"] if result["time"] > 0 else 0,
            }
        )

    rows.append(
        {
            "version": "Procesos",
            "workers": process_workers,
            "time": process_time,
            "speedup": sequential_time / process_time if process_time > 0 else 0,
        }
    )

    return rows


def print_comparative_table(rows: list[dict]) -> None:
    print("\n" + "=" * 70)
    print("TABLA COMPARATIVA DE RESULTADOS")
    print("=" * 70)
    print(f"{'Versión':<15}{'Trabajadores':<15}{'Tiempo (s)':<15}{'Speedup':<15}")
    print("-" * 60)

    for row in rows:
        print(
            f"{row['version']:<15}"
            f"{row['workers']:<15}"
            f"{row['time']:<15.4f}"
            f"{row['speedup']:<15.4f}"
        )


# -------------------------------------------------------------------
# EXPORTACIÓN DE RESULTADOS A TXT
# -------------------------------------------------------------------
# Estas funciones generan un reporte en texto plano.
def build_metrics_text(title: str, metrics: dict, elapsed: float) -> list[str]:
    return [
        "=" * 70,
        title,
        "=" * 70,
        f"Total de logs analizados:     {metrics['total_logs']}",
        f"Errores detectados:           {metrics['errors']}",
        f"Advertencias detectadas:      {metrics['warnings']}",
        f"Eventos exitosos:             {metrics['success']}",
        f"Eventos sospechosos:          {metrics['suspicious']}",
        f"Eventos con alta latencia:    {metrics['high_latency_events']}",
        f"Tiempo promedio respuesta:    {metrics['avg_response_time_ms']:.2f} ms",
        f"Bytes totales enviados:       {metrics['total_bytes_sent']}",
        f"Top 3 endpoints:              {metrics['top_3_endpoints']}",
        f"Peticiones por servidor:      {metrics['requests_per_server']}",
        f"Tiempo de ejecución:          {elapsed:.4f} segundos",
        "",
    ]


def build_comparison_text(sequential_time: float, threaded_time: float, process_time: float) -> list[str]:
    threaded_speedup = sequential_time / threaded_time if threaded_time > 0 else 0
    process_speedup = sequential_time / process_time if process_time > 0 else 0

    lines = [
        "=" * 70,
        "COMPARACIÓN DE DESEMPEÑO",
        "=" * 70,
        f"Tiempo secuencial:            {sequential_time:.4f} s",
        f"Tiempo con hilos:             {threaded_time:.4f} s",
        f"Tiempo con procesos:          {process_time:.4f} s",
        f"Speedup hilos:                {threaded_speedup:.4f}x",
        f"Speedup procesos:             {process_speedup:.4f}x",
    ]

    if threaded_time < sequential_time:
        lines.append("Resultado hilos:              mejora respecto a la versión secuencial")
    else:
        lines.append("Resultado hilos:              no mejora; posible efecto del GIL/costo de sincronización")

    if process_time < sequential_time:
        lines.append("Resultado procesos:           mejora respecto a la versión secuencial")
    else:
        lines.append("Resultado procesos:           no mejora; posible overhead de IPC o tamaño de prueba pequeño")

    lines.append("")
    return lines


def export_results_to_txt(
    sequential_metrics: dict,
    sequential_time: float,
    thread_results: list[dict],
    multiprocess_metrics: dict,
    process_time: float,
    comparative_rows: list[dict],
    output_path: str = "resultados_proyecto.txt",
) -> None:
    # Se construye un reporte completo con configuración, resultados
    # y comparación final para dejar evidencia en un archivo .txt.
    lines = [
        "PROYECTO FINAL - PROGRAMACIÓN PARALELA Y CONCURRENTE",
        "Sistema concurrente de análisis de logs",
        "",
        "CONFIGURACIÓN DEL EXPERIMENTO",
        f"Logs generados:               {NUM_LOGS}",
        f"Configuraciones de hilos:     {THREAD_CONFIGS}",
        f"Procesos de trabajo:          {PROCESS_WORKERS}",
        f"Carga CPU por evento:         {CPU_COST}",
        "",
    ]

    lines.extend(build_metrics_text("VERSIÓN SECUENCIAL", sequential_metrics, sequential_time))

    for result in thread_results:
        lines.extend(
            build_metrics_text(
                f"VERSIÓN CON HILOS (PRODUCTOR-CONSUMIDOR) - {result['workers']} HILO(S)",
                result["metrics"],
                result["time"],
            )
        )

    lines.extend(build_metrics_text("VERSIÓN CON PROCESOS", multiprocess_metrics, process_time))

    thread_result_4 = next((result for result in thread_results if result["workers"] == 4), None)
    if thread_result_4 is not None:
        lines.extend(build_comparison_text(sequential_time, thread_result_4["time"], process_time))

    lines.extend(
        [
            "=" * 70,
            "TABLA COMPARATIVA DE RESULTADOS",
            "=" * 70,
            f"{'Versión':<15}{'Trabajadores':<15}{'Tiempo (s)':<15}{'Speedup':<15}",
            "-" * 60,
        ]
    )

    for row in comparative_rows:
        lines.append(
            f"{row['version']:<15}"
            f"{row['workers']:<15}"
            f"{row['time']:<15.4f}"
            f"{row['speedup']:<15.4f}"
        )

    lines.append("")

    Path(output_path).write_text("\n".join(lines), encoding="utf-8")
    print(f"\nReporte exportado correctamente a: {output_path}")


# -------------------------------------------------------------------
# FUNCIÓN PRINCIPAL
# -------------------------------------------------------------------
def main() -> None:
    print("=" * 70)
    print("PROYECTO FINAL - PROGRAMACIÓN PARALELA Y CONCURRENTE")
    print("Sistema concurrente de análisis de logs")
    print("=" * 70)
    print(f"Logs a generar:               {NUM_LOGS}")
    print(f"Configuraciones de hilos:     {THREAD_CONFIGS}")
    print(f"Procesos de trabajo:          {PROCESS_WORKERS}")
    print(f"Carga CPU por evento:         {CPU_COST}")
    print("\nGenerando logs de prueba...")

    logs = generate_logs(NUM_LOGS)
    print("Logs generados correctamente.")

    print("\nEjecutando versión secuencial...")
    sequential_metrics, sequential_time = sequential_processing(logs)
    print_metrics("VERSIÓN SECUENCIAL", sequential_metrics, sequential_time)

    thread_results = []
    thread_result_4 = None

    for workers in THREAD_CONFIGS:
        print(f"\nEjecutando versión concurrente con {workers} hilo(s)...")
        threaded_metrics, threaded_time = threaded_processing(logs, workers)
        print_metrics(
            f"VERSIÓN CON HILOS (PRODUCTOR-CONSUMIDOR) - {workers} HILO(S)",
            threaded_metrics,
            threaded_time,
        )

        result = {
            "workers": workers,
            "metrics": threaded_metrics,
            "time": threaded_time,
        }
        thread_results.append(result)

        if workers == 4:
            thread_result_4 = result

    print("\nEjecutando versión paralela con procesos...")
    multiprocess_metrics, process_time = multiprocess_processing(logs, PROCESS_WORKERS)
    print_metrics("VERSIÓN CON PROCESOS", multiprocess_metrics, process_time)

    if thread_result_4 is not None:
        print_comparison(sequential_time, thread_result_4["time"], process_time)

    comparative_rows = build_comparative_rows(
        sequential_time,
        thread_results,
        process_time,
        PROCESS_WORKERS,
    )
    print_comparative_table(comparative_rows)

    # Exportamos los resultados a un archivo de texto.
    export_results_to_txt(
        sequential_metrics,
        sequential_time,
        thread_results,
        multiprocess_metrics,
        process_time,
        comparative_rows,
    )


# -------------------------------------------------------------------
# PUNTO DE ENTRADA
# -------------------------------------------------------------------
# Esta condición es obligatoria cuando se usa multiprocessing en Python.
if __name__ == "__main__":
    main()


