import struct
import math

class MD4:
    """Реализация хэш-функции MD4"""
    
    def __init__(self):
        # Начальные значения регистров (константы MD4)
        self.h = [
            0x67452301,  # A
            0xEFCDAB89,  # B
            0x98BADCFE,  # C
            0x10325476   # D
        ]
        
        # Константы для раундов
        self.k = [0x5A827999, 0x6ED9EBA1]
        
    def _left_rotate(self, x, n):
        """Циклический сдвиг влево на n бит (32-битные числа)"""
        return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))
    
    def _f(self, x, y, z):
        """Функция F: (x ∧ y) ∨ (¬x ∧ z)"""
        return (x & y) | ((~x) & z)
    
    def _g(self, x, y, z):
        """Функция G: (x ∧ y) ∨ (x ∧ z) ∨ (y ∧ z)"""
        return (x & y) | (x & z) | (y & z)
    
    def _h(self, x, y, z):
        """Функция H: x ⊕ y ⊕ z"""
        return x ^ y ^ z
    
    def _pad_message(self, message):
        """Дополнение сообщения до длины, кратной 512 битам"""
        # Преобразуем строку в байты
        if isinstance(message, str):
            message = message.encode('utf-8')
        
        # Исходная длина в битах
        original_length = len(message) * 8
        
        # Добавляем бит '1' (байт 0x80)
        message += b'\x80'
        
        # Добавляем нули до тех пор, пока длина не станет сравнима с 448 по модулю 512
        while (len(message) * 8) % 512 != 448:
            message += b'\x00'
        
        # Добавляем исходную длину в битах (64 бита, little-endian)
        message += struct.pack('<Q', original_length)
        
        return message
    
    def _process_block(self, block):
        """Обработка одного 512-битного блока"""
        # Разбиваем блок на 16 слов по 32 бита (little-endian)
        words = list(struct.unpack('<16I', block))
        
        # Копируем начальные значения
        a, b, c, d = self.h
        
        # Раунд 1: 16 операций
        # Раунд 1 использует функцию F
        # Порядок индексов: 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        # Сдвиги: 3,7,11,19 для каждого блока из 4 операций
        shifts_1 = [3, 7, 11, 19]
        
        for i in range(16):
            k = i
            s = shifts_1[i % 4]
            a, b, c, d = self._round1(a, b, c, d, words[k], s)
        
        # Раунд 2: 16 операций
        # Раунд 2 использует функцию G
        # Порядок индексов: 0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15
        # Сдвиги: 3,5,9,13
        shifts_2 = [3, 5, 9, 13]
        order_2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
        
        for i in range(16):
            k = order_2[i]
            s = shifts_2[i % 4]
            a, b, c, d = self._round2(a, b, c, d, words[k], s)
        
        # Раунд 3: 16 операций
        # Раунд 3 использует функцию H
        # Порядок индексов: 0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15
        # Сдвиги: 3,9,11,15
        shifts_3 = [3, 9, 11, 15]
        order_3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        
        for i in range(16):
            k = order_3[i]
            s = shifts_3[i % 4]
            a, b, c, d = self._round3(a, b, c, d, words[k], s)
        
        # Обновляем значения регистров
        self.h[0] = (self.h[0] + a) & 0xFFFFFFFF
        self.h[1] = (self.h[1] + b) & 0xFFFFFFFF
        self.h[2] = (self.h[2] + c) & 0xFFFFFFFF
        self.h[3] = (self.h[3] + d) & 0xFFFFFFFF
    
    def _round1(self, a, b, c, d, x, s):
        """Одна операция раунда 1"""
        a = (a + self._f(b, c, d) + x) & 0xFFFFFFFF
        a = self._left_rotate(a, s)
        return d, a, b, c
    
    def _round2(self, a, b, c, d, x, s):
        """Одна операция раунда 2"""
        a = (a + self._g(b, c, d) + x + self.k[0]) & 0xFFFFFFFF
        a = self._left_rotate(a, s)
        return d, a, b, c
    
    def _round3(self, a, b, c, d, x, s):
        """Одна операция раунда 3"""
        a = (a + self._h(b, c, d) + x + self.k[1]) & 0xFFFFFFFF
        a = self._left_rotate(a, s)
        return d, a, b, c
    
    def hash(self, message):
        """Вычисление MD4 хэша от сообщения"""
        # Дополняем сообщение
        padded_message = self._pad_message(message)
        
        # Сбрасываем регистры
        self.h = [
            0x67452301,  # A
            0xEFCDAB89,  # B
            0x98BADCFE,  # C
            0x10325476   # D
        ]
        
        # Обрабатываем каждый 512-битный блок
        for i in range(0, len(padded_message), 64):
            block = padded_message[i:i+64]
            self._process_block(block)
        
        # Возвращаем хэш как 128-битное число в hex-формате
        return ''.join(f'{x:08x}' for x in self.h)
    
    def hash_bytes(self, message):
        """Возвращает хэш в виде байтов"""
        if isinstance(message, str):
            message = message.encode('utf-8')
        
        hex_hash = self.hash(message)
        return bytes.fromhex(hex_hash)


# Пример использования
if __name__ == "__main__":
    md4 = MD4()
    
    # Тестовые примеры
    test_strings = [
        "",
        "a",
        "abc",
        "message digest",
        "abcdefghijklmnopqrstuvwxyz",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890"
    ]
    
    print("MD4 Hash Examples:")
    print("-" * 80)
    
    for test in test_strings:
        hash_result = md4.hash(test)
        print(f'MD4("{test}") = {hash_result}')
    
    # Демонстрация работы с байтами
    print("\n" + "-" * 80)
    print("Example with bytes:")
    data = b"Hello, World!"
    hash_bytes = md4.hash_bytes(data)
    print(f'Message: {data}')
    print(f'MD4 hash (bytes): {hash_bytes.hex()}')
    print(f'MD4 hash (string): {md4.hash(data)}')