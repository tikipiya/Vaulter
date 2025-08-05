#!/usr/bin/env python3
"""
vaulter ライブラリの使用例
"""

from vaulter import Vault, generate_key

def main():
    print("=== vaulter ライブラリ使用例 ===\n")
    
    # 1. 基本的な使用例
    print("1. 基本的な使用例")
    secret = Vault("API_KEY", value="sk_live_abc123")
    print(f"作成: {secret}")
    print(f"取得: {secret.get()}")
    print()
    
    # 2. 値の更新
    print("2. 値の更新")
    secret.set("new_api_key_456")
    print(f"更新後: {secret.get()}")
    print()
    
    # 3. JSONシリアライズ
    print("3. JSONシリアライズ")
    encrypted_data = secret.to_json()
    print(f"JSONデータ: {encrypted_data[:50]}...")
    
    # 復元（同じキーを使用）
    restored = Vault.from_json(encrypted_data, key=secret._key)
    print(f"復元後: {restored.get()}")
    print()
    
    # 4. グローバルキーの使用
    print("4. グローバルキーの使用")
    global_key = generate_key()
    Vault.set_global_key(global_key)
    
    vault1 = Vault("SECRET1", value="value1")
    vault2 = Vault("SECRET2", value="value2")
    
    print(f"Vault1: {vault1.get()}")
    print(f"Vault2: {vault2.get()}")
    print(f"同じキーを使用: {vault1._key == vault2._key}")
    
    # グローバルキーでのJSON復元
    json_data = vault1.to_json()
    restored_global = Vault.from_json(json_data)  # グローバルキーが使用される
    print(f"グローバルキーで復元: {restored_global.get()}")
    print()
    
    # 5. カスタムキーの使用
    print("5. カスタムキーの使用")
    custom_key = generate_key()
    custom_vault = Vault("CUSTOM_SECRET", value="custom_value", key=custom_key)
    print(f"カスタムキー: {custom_vault.get()}")
    print()
    
    # 6. メモリクリア
    print("6. メモリクリア")
    print(f"クリア前: {secret}")
    secret.wipe()
    print(f"クリア後: {secret}")
    print("取得しようとするとエラー:")
    try:
        secret.get()
    except Exception as e:
        print(f"エラー: {e}")
    print()
    
    # 7. エラーハンドリング
    print("7. エラーハンドリング")
    try:
        # 不正なキーサイズ
        short_key = b"short"
        Vault("TEST", key=short_key)
    except Exception as e:
        print(f"不正なキーサイズ: {e}")
    
    try:
        # 空のVaultから取得
        empty_vault = Vault("EMPTY")
        empty_vault.get()
    except Exception as e:
        print(f"空のVault: {e}")
    
    print("\n=== 使用例完了 ===")

if __name__ == "__main__":
    main() 