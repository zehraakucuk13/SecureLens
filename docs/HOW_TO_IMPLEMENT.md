# SecureLens RAG kurulumu ve örnek çalıştırma

`rag.zip` dosyasını açınca bu rehber, MIT lisansı, `rag_demo.py`, `app/rag.py` ve `app/knowledge/` altındaki 40 CWE kaydı aynı dizinde bulunur. Örnek Python 3.10 veya üstüyle çalışır ve Python paket kurulumu gerektirmez.

SecureLens'in Docker sürümü yerel TF‑IDF tarzı aramayı kullanır. Uygulama kodu ve varsa statik bulguları sorguya dönüştürür. En ilgili CWE kayıtlarının kontrol ve güvenli uygulama bilgilerini yerel Ollama istemine ekler. Rehberde aynı bilgi tabanını Ollama ile yoğun vektörlere dönüştürmek için de bir örnek bulunur.

## Windows ve yerel Ollama

`rag.zip` dosyasının bulunduğu dizinde PowerShell'i açıp arşivi çıkarın. İlk komut yalnızca yerel RAG aramasını çalıştırır.

```powershell
Expand-Archive -LiteralPath .\rag.zip -DestinationPath .\securelens-rag-demo
Set-Location .\securelens-rag-demo
python -B .\rag_demo.py
```

Ollama çalışırken `ollama list` çıktısında `qwen2.5-coder:3b` etiketini kontrol edin. Servis kapalıysa ayrı bir terminalde `ollama serve` komutuyla başlatın. Arama sonucunu yerel modele vermek için arşivi açtığınız terminalde şu komutları çalıştırın.

```powershell
ollama list
python -B .\rag_demo.py --ask
ollama ps
```

Örnek, varsayılan olarak `http://127.0.0.1:11434` adresini ve `qwen2.5-coder:3b` modelini kullanır. Aynı makinede farklı bir Ollama portu kullanılıyorsa adresi `--ollama-url` ile verebilirsiniz. Model çağrısı `num_gpu=0` ile CPU kullanır.

## Ubuntu WSL

Python 3.10 veya üstünü ve Linux Ollama'yı aynı Ubuntu WSL dağıtımında hazırlayın. `rag.zip` dosyasını Ubuntu'daki çalışma dizinine alın. Windows'taki dosyayı kullanıyorsanız WSL içinden `/mnt/c/` altındaki yoluyla erişebilirsiniz. Ubuntu terminalinde arşivi çıkarın ve RAG aramasını çalıştırın.

```bash
python3 -m zipfile -e rag.zip securelens-rag-demo
cd securelens-rag-demo
python3 -B rag_demo.py
```

Ollama servisi kapalıysa ayrı bir Ubuntu terminalinde yerel servisi başlatın.

```bash
OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 ollama serve
```

Arşivi açtığınız Ubuntu terminalinde model etiketini kontrol edip örneği çalıştırın.

```bash
ollama list
python3 -B rag_demo.py --ask
ollama ps
```

İki süreç aynı Ubuntu dağıtımında çalışır ve `127.0.0.1` üzerinden haberleşir. Böylece aynı RAG paketi ve istemci kodu Windows ve Ubuntu'da kullanılabilir.

## Modelleri çevrimdışı kullanım için hazırlama

Değerlendirmeden önce hedef makinede Ollama ve `qwen2.5-coder:3b` önbelleği hazır olmalıdır. İnternet erişimi olan hazırlık makinesinde model önbelleğini önceden oluşturabilirsiniz.

```text
ollama pull qwen2.5-coder:3b
```

Modeli başka makineye aktarırken Ollama model dizinindeki `blobs` ve `manifests` klasörlerini birlikte kopyalayın. Hedef makinede Ollama servisini başlatmadan önce `OLLAMA_MODELS` değişkeniyle bu iki klasörü içeren dizini gösterebilirsiniz. `ollama list` ile model etiketini doğruladıktan sonra taramayı çevrimdışı çalıştırın.

## Örnek sonuç ve projeye bağlama

`rag_demo.py` parametreli SQL sorgusu içeren kısa Python kodunu metin olarak inceler. Yerel aramanın ilk kaydı `CWE-89 SQL Injection` olur. `--ask` ile model uygun CWE kaydını seçer ve kayıttaki parametre bağlama önerisini `recommended_guard` alanında döndürür.

Kendi kodunuzda arşivdeki `app/knowledge/` dizinini `app/rag.py` ile aynı `app/` dizininde tutun. Kaynak metninden en ilgili kayıtları şöyle alabilirsiniz.

```python
from app.rag import KnowledgeBase, source_query
from rag_demo import SOURCE

knowledge = KnowledgeBase()
entries = knowledge.retrieve(source_query([SOURCE]), limit=3)
print([entry["id"] for entry in entries])
```

Her kaydın `id`, `detection` ve `safe_pattern` alanlarını kaynak metinle birlikte model istemine ekleyin. `rag_demo.py` içindeki `ask()` işlevi bu bağlamı mevcut `OllamaClient.generate_json()` çağrısına iletir. Tam projede `app/agents.py`, aynı kayıtları analist ve doğrulayıcıya sunar.

Hazır SecureLens Docker imajıyla WebUI'yi çalıştırmak için proje kökünden `start.bat` dosyasını açın. `http://127.0.0.1:8765` adresindeki **New Scan** bölümüne `rag_demo.py` içindeki örnek kaynak metnini yapıştırın. Raporun bilgi bölümünde taramada kullanılan yerel CWE kayıtları görünür. Docker ile host Ollama arasındaki varsayılan bağlantı `http://host.docker.internal:11434` adresidir.

## Ollama ile vektör embedding örneği

Hazırlık makinesinde küçük bir embedding modelini yerel önbelleğe alın.

```text
ollama pull all-minilm
```

Değerlendirmeden önce `ollama list` çıktısında hem embedding modelini hem de yanıt üreten `qwen2.5-coder:3b` modelini doğrulayın.

Vektör aramasını arşiv dizininde şu komutla çalıştırın. Windows'ta `python3` yerine `python` kullanın.

```bash
python3 -B rag_demo.py --embed-model all-minilm --ask
```

Örnek, kaynak sorgusunu ve CWE kayıtlarını yerel Ollama'nın `/api/embed` uç noktasına gönderir. Sorgu vektörüyle kayıt vektörleri arasındaki kosinüs benzerliğine göre ilk üç kaydı seçer. `--ask` bu kayıtları yanıt modeli için bağlama ekler. `--embed-model` seçenekli arama bu örnekte kullanılır. WebUI kendi yerel TF‑IDF aramasıyla başlar.

## Paketi yeniden oluşturma

GitHub deposunun kökünde aşağıdaki komutu çalıştırın. Komut, güncel bilgi kayıtlarını, arama kodunu, bu rehberi, çalıştırılabilir örneği ve lisansı kökteki `rag.zip` dosyasına yerleştirir.

```text
python scripts/build_rag_zip.py
```
