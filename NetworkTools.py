#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Модуль автоматизированной диагностики состояния сети.
Выполняет параллельное сканирование подсети, измеряет задержки и потери пакетов,
определяет имена устройств и формирует текстовый отчёт.
"""

import subprocess
import ipaddress
import configparser
import logging
import concurrent.futures
import socket
import re
import os
import sys
from datetime import datetime

# Константы по умолчанию
DEFAULT_CONFIG = {
    'subnet': '192.168.1.0/24',
    'ping_count': 4,
    'ping_timeout': 500,
    'max_workers': 50,
    'report_dir': './reports',
    'log_dir': './logs',
    'log_level': 'INFO'
}

def setup_logging(log_dir, log_level):
    """Настройка системы логирования"""
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, 'net_diag.log')
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format='%(asctime)s | %(levelname)s | %(message)s',
        handlers=[
            logging.FileHandler(log_file, encoding='utf-8'),
            logging.StreamHandler(sys.stdout)
        ]
    )
    logging.info('Система логирования инициализирована')

def read_config(config_path='config.ini'):
    """Чтение конфигурационного файла. При отсутствии – значения по умолчанию."""
    config = DEFAULT_CONFIG.copy()
    if not os.path.exists(config_path):
        logging.warning(f'Файл конфигурации {config_path} не найден. Используются значения по умолчанию.')
        return config
    parser = configparser.ConfigParser()
    parser.read(config_path, encoding='utf-8')
    try:
        if 'NETWORK' in parser:
            config['subnet'] = parser['NETWORK'].get('subnet', DEFAULT_CONFIG['subnet'])
        if 'PING' in parser:
            config['ping_count'] = parser['PING'].getint('count', DEFAULT_CONFIG['ping_count'])
            config['ping_timeout'] = parser['PING'].getint('timeout', DEFAULT_CONFIG['ping_timeout'])
        if 'THREADS' in parser:
            config['max_workers'] = parser['THREADS'].getint('max_workers', DEFAULT_CONFIG['max_workers'])
        if 'PATHS' in parser:
            config['report_dir'] = parser['PATHS'].get('report_dir', DEFAULT_CONFIG['report_dir'])
            config['log_dir'] = parser['PATHS'].get('log_dir', DEFAULT_CONFIG['log_dir'])
        if 'LOGGING' in parser:
            config['log_level'] = parser['LOGGING'].get('level', DEFAULT_CONFIG['log_level'])
    except Exception as e:
        logging.error(f'Ошибка чтения конфигурации: {e}. Используются значения по умолчанию.')
    return config

def get_hosts_from_subnet(subnet):
    """Генерирует список всех IP-адресов в заданной подсети."""
    try:
        network = ipaddress.IPv4Network(subnet, strict=False)
        hosts = list(network.hosts())  # исключает адрес сети и широковещательный
        return [str(ip) for ip in hosts]
    except Exception as e:
        logging.error(f'Ошибка разбора подсети {subnet}: {e}')
        return []

def parse_ping_output(output, lang='ru'):
    """Извлекает из вывода ping минимальную, среднюю, максимальную задержку и процент потерь."""
    result = {'min': None, 'avg': None, 'max': None, 'loss': 100.0}
    if lang == 'ru':
        loss_match = re.search(r'потеряно\s*=\s*(\d+)', output)
        min_match = re.search(r'Минимальное\s*=\s*(\d+)', output)
        max_match = re.search(r'Максимальное\s*=\s*(\d+)', output)
        avg_match = re.search(r'Среднее\s*=\s*(\d+)', output)
    else:
        loss_match = re.search(r'Lost\s*=\s*(\d+)', output, re.IGNORECASE)
        min_match = re.search(r'Minimum\s*=\s*(\d+)', output, re.IGNORECASE)
        max_match = re.search(r'Maximum\s*=\s*(\d+)', output, re.IGNORECASE)
        avg_match = re.search(r'Average\s*=\s*(\d+)', output, re.IGNORECASE)
    if loss_match:
        sent = re.search(r'отправлено\s*=\s*(\d+)', output)
        received = re.search(r'получено\s*=\s*(\d+)', output)
        if sent and received:
            s = int(sent.group(1))
            r = int(received.group(1))
            result['loss'] = 100.0 * (s - r) / s if s > 0 else 100.0
    if min_match:
        result['min'] = int(min_match.group(1))
    if max_match:
        result['max'] = int(max_match.group(1))
    if avg_match:
        result['avg'] = int(avg_match.group(1))
    return result

def check_host(ip, config):
    """Проверяет доступность одного узла и возвращает словарь с результатами."""
    count = config['ping_count']
    timeout = config['ping_timeout']
    cmd = ['ping', '-n', str(count), '-w', str(timeout), ip]
    result_dict = {
        'ip': ip,
        'hostname': None,
        'min_rtt': None,
        'avg_rtt': None,
        'max_rtt': None,
        'loss': 100.0
    }
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            timeout=(count * timeout // 1000 + 2)
        )
        if proc.returncode != 0:
            logging.debug(f'Узел {ip} не ответил на ping (код {proc.returncode})')
            return result_dict
        # Декодируем вывод с учётом кодировки Windows
        output = proc.stdout.decode('cp866', errors='replace')
        # Определяем язык вывода (по наличию русских букв)
        lang = 'ru' if any(ord(c) > 127 for c in output[:200]) else 'en'
        parsed = parse_ping_output(output, lang)
        result_dict.update({
            'min_rtt': parsed['min'],
            'avg_rtt': parsed['avg'],
            'max_rtt': parsed['max'],
            'loss': parsed['loss']
        })
        # Обратный DNS-запрос
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            result_dict['hostname'] = hostname
        except socket.herror:
            logging.debug(f'Нет PTR-записи для {ip}')
        except Exception as e:
            logging.warning(f'Ошибка DNS для {ip}: {e}')
    except subprocess.TimeoutExpired:
        logging.warning(f'Таймаут при проверке узла {ip}')
    except Exception as e:
        logging.error(f'Необработанная ошибка при проверке {ip}: {e}')
    return result_dict

def scan_network(hosts, config):
    """Параллельное сканирование всех адресов с помощью пула потоков."""
    results = []
    max_workers = config.get('max_workers', 50)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {executor.submit(check_host, ip, config): ip for ip in hosts}
        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                result = future.result()
                results.append(result)
            except Exception as e:
                logging.error(f'Ошибка при обработке {ip}: {e}')
                results.append({'ip': ip, 'error': str(e)})
    return results

def generate_report(results, config, start_time, duration):
    """Формирует текст отчёта на основе результатов сканирования."""
    lines = []
    lines.append('=' * 80)
    lines.append(f'ОТЧЁТ О ДИАГНОСТИКЕ СЕТИ')
    lines.append('=' * 80)
    lines.append(f'Дата и время начала: {start_time.strftime("%Y-%m-%d %H:%M:%S")}')
    lines.append(f'Сканируемая подсеть: {config["subnet"]}')
    lines.append(f'Параметры ping: {config["ping_count"]} запросов, таймаут {config["ping_timeout"]} мс')
    lines.append(f'Время сканирования: {duration:.2f} секунд')
    lines.append('')
    # Подсчёт активных и недоступных
    active = [r for r in results if r.get('loss', 100.0) < 100]
    inactive = [r for r in results if r.get('loss', 100.0) == 100]
    lines.append(f'Сводка: проверено {len(results)} адресов, активных {len(active)}, недоступных {len(inactive)}')
    lines.append('')
    # Таблица активных узлов
    lines.append('Активные узлы:')
    lines.append('-' * 80)
    lines.append(f'{"IP-адрес":<18} {"Имя хоста":<25} {"Мин(мс)":<8} {"Ср(мс)":<8} {"Макс(мс)":<8} {"Потери%":<8}')
    lines.append('-' * 80)
    for r in sorted(active, key=lambda x: [int(p) for p in x['ip'].split('.')]):
        hostname_val = r.get('hostname')
        host = (hostname_val if hostname_val is not None else '—')[:25]
        min_rtt = str(r.get('min_rtt', '—')) if r.get('min_rtt') is not None else '—'
        avg_rtt = str(r.get('avg_rtt', '—')) if r.get('avg_rtt') is not None else '—'
        max_rtt = str(r.get('max_rtt', '—')) if r.get('max_rtt') is not None else '—'
        loss = f"{r.get('loss', 100):.0f}" if r.get('loss') is not None else '—'
        lines.append(f'{r["ip"]:<18} {host:<25} {min_rtt:<8} {avg_rtt:<8} {max_rtt:<8} {loss:<8}')
    lines.append('')
    # Недоступные узлы
    if inactive:
        lines.append('Недоступные узлы:')
        lines.append(', '.join([r['ip'] for r in inactive[:20]]))
        if len(inactive) > 20:
            lines.append(f'... и ещё {len(inactive) - 20} адресов. Подробности в логе.')
    lines.append('')
    lines.append('Конец отчёта.')
    return '\n'.join(lines)

def main():
    """Основная функция."""
    start_time = datetime.now()
    config = read_config()
    setup_logging(config['log_dir'], config['log_level'])
    logging.info('Запуск диагностики сети')
    hosts = get_hosts_from_subnet(config['subnet'])
    if not hosts:
        logging.error('Нет адресов для сканирования. Проверьте конфигурацию подсети.')
        return
    logging.info(f'Начало сканирования {len(hosts)} адресов')
    results = scan_network(hosts, config)
    duration = (datetime.now() - start_time).total_seconds()
    logging.info(f'Сканирование завершено за {duration:.2f} секунд')
    report = generate_report(results, config, start_time, duration)
    os.makedirs(config['report_dir'], exist_ok=True)
    report_filename = f"scan_{start_time.strftime('%Y%m%d_%H%M%S')}.txt"
    report_path = os.path.join(config['report_dir'], report_filename)
    try:
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(report)
        logging.info(f'Отчёт сохранён: {report_path}')
    except Exception as e:
        logging.error(f'Ошибка сохранения отчёта: {e}')
    logging.info('Завершение работы диагностического модуля')

if __name__ == '__main__':
    main()