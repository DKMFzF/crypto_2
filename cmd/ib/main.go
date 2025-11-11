package main

import (
	cryptoRand "crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/text/encoding/charmap"
)

const (
	nSize           = 35
	codeBaseBytes   = 256
	millerRabinIter = 20
)

var (
	rsaInstance     *RSA
	encryptedDataMu sync.RWMutex
	encryptedData   []*big.Int
)

func main() {
	rsaInstance = NewRSA()

	http.HandleFunc("/", indexHandler)
	http.HandleFunc("/encrypt", encryptHandler)
	http.HandleFunc("/decrypt", decryptHandler)
	fmt.Println("Запуск сервера на http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func indexHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

type encryptReq struct {
	Text string `json:"text"`
}
type encryptResp struct {
	Result string   `json:"result"`
	Blocks []string `json:"blocks"`
	Error  string   `json:"error,omitempty"`
}

func encryptHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req encryptReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	text := strings.TrimSpace(req.Text)

	if text == "" {
		encryptedDataMu.Lock()
		encryptedData = nil
		encryptedDataMu.Unlock()

		json.NewEncoder(w).Encode(encryptResp{
			Result: "Введите текст для шифрования!",
		})
		return
	}

	rsaInstance = NewRSA()

	blocks, err := rsaInstance.Encrypt(text)
	if err != nil {
		json.NewEncoder(w).Encode(encryptResp{
			Error: err.Error(),
		})
		return
	}

	encryptedDataMu.Lock()
	encryptedData = make([]*big.Int, len(blocks))
	for i := range blocks {
		encryptedData[i] = new(big.Int).Set(blocks[i])
	}
	encryptedDataMu.Unlock()

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Исходный текст: %s\n\n", text))
	sb.WriteString("Зашифрованные блоки:\n")

	blockStrs := make([]string, len(blocks))
	for i, b := range blocks {
		blockStrs[i] = b.String()
		sb.WriteString(fmt.Sprintf("Блок %d: %s\n", i+1, blockStrs[i]))
	}

	json.NewEncoder(w).Encode(encryptResp{
		Result: sb.String(),
		Blocks: blockStrs,
	})
}

type decryptReq struct {
	Text string `json:"text"`
}

type decryptResp struct {
	Result string   `json:"result"`
	Blocks []string `json:"blocks"`
	Error  string   `json:"error,omitempty"`
}

func decryptHandler(w http.ResponseWriter, r *http.Request) {
	var req decryptReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	if strings.TrimSpace(req.Text) == "" {
		json.NewEncoder(w).Encode(decryptResp{
			Result: "Введите текст и сначала зашифруйте его!",
		})
		return
	}

	encryptedDataMu.RLock()
	local := encryptedData
	encryptedDataMu.RUnlock()

	if local == nil || len(local) == 0 {
		json.NewEncoder(w).Encode(decryptResp{
			Result: "Сначала зашифруйте текст!",
		})
		return
	}

	decrypted, usedBlocks, err := rsaInstance.Decrypt(local)
	if err != nil {
		json.NewEncoder(w).Encode(decryptResp{
			Error: err.Error(),
		})
		return
	}

	if decrypted != strings.TrimSpace(req.Text) {
		json.NewEncoder(w).Encode(decryptResp{
			Result: "Вы изменили текст! Сначала зашифруйте его заново.",
		})
		return
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Расшифрованный текст: %s\n\n", decrypted))
	sb.WriteString("Использованные зашифрованные блоки:\n")
	blockStrs := make([]string, len(usedBlocks))
	for i, b := range usedBlocks {
		blockStrs[i] = b.String()
		sb.WriteString(fmt.Sprintf("Блок %d: %s\n", i+1, b.String()))
	}

	json.NewEncoder(w).Encode(decryptResp{
		Result: sb.String(),
		Blocks: blockStrs,
	})
}

type RSA struct {
	n            *big.Int
	s            *big.Int
	e            *big.Int
	blockSize    int
	codeEncoder  *charmap.Charmap
	codeDecoder  *charmap.Charmap
	codeBaseByte int
}

func NewRSA() *RSA {
	r := &RSA{
		codeEncoder:  charmap.Windows1251,
		codeDecoder:  charmap.Windows1251,
		codeBaseByte: codeBaseBytes,
	}

	pSize := (nSize + 1) / 2
	qSize := nSize - pSize

	var p, q *big.Int
	for {
		p = generateSizedPrimeDecimal(pSize)
		q = generateSizedPrimeDecimal(qSize)
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if len(n.String()) == nSize {
			r.n = n
			break
		}
	}

	pm1 := new(big.Int).Sub(p, big.NewInt(1))
	qm1 := new(big.Int).Sub(q, big.NewInt(1))
	d := new(big.Int).Mul(pm1, qm1)

	for {
		s, err := randIntBelow(d)
		if err != nil {
			panic(err)
		}
		if s.Sign() <= 0 {
			continue
		}
		if new(big.Int).GCD(nil, nil, s, d).Cmp(big.NewInt(1)) == 0 {
			r.s = s
			break
		}
	}

	e := new(big.Int).ModInverse(r.s, d)
	if e == nil {
		return NewRSA()
	}
	r.e = e

	r.blockSize = r.calculateBlockSize()
	return r
}

func (r *RSA) calculateBlockSize() int {
	tmp := new(big.Int).Set(r.n)
	count := 0
	zero := big.NewInt(0)
	b256 := big.NewInt(256)
	for tmp.Cmp(zero) > 0 {
		tmp.Div(tmp, b256)
		count++
	}
	maxBlockSize := int(count)
	if maxBlockSize-1 < 1 {
		return 1
	}
	return maxBlockSize - 1
}

func (r *RSA) Encrypt(text string) ([]*big.Int, error) {
	encBytes, err := r.codeEncoder.NewEncoder().Bytes([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("кодировка в cp1251: %w", err)
	}
	asciiCodes := make([]int, len(encBytes))
	for i, b := range encBytes {
		asciiCodes[i] = int(b)
	}

	blocks := r.createBlocks(asciiCodes)

	encrypted := make([]*big.Int, 0, len(blocks))
	for _, block := range blocks {
		m := r.blockToNumber(block)
		c := new(big.Int).Exp(m, r.s, r.n)
		encrypted = append(encrypted, c)
	}
	return encrypted, nil
}

func (r *RSA) Decrypt(blocks []*big.Int) (string, []*big.Int, error) {
	decryptedBlocks := make([][]int, 0, len(blocks))
	for _, c := range blocks {
		m := new(big.Int).Exp(c, r.e, r.n)
		block := r.numberToBlock(m)
		decryptedBlocks = append(decryptedBlocks, block)
	}
	var asciiCodes []byte
	for _, bl := range decryptedBlocks {
		for _, v := range bl {
			asciiCodes = append(asciiCodes, byte(v))
		}
	}
	decBytes, err := r.codeDecoder.NewDecoder().Bytes(asciiCodes)
	if err != nil {
		return "", nil, fmt.Errorf("декодирование cp1251: %w", err)
	}
	return string(decBytes), blocks, nil
}

func (r *RSA) createBlocks(asciiCodes []int) [][]int {
	blocks := [][]int{}
	for i := 0; i < len(asciiCodes); i += r.blockSize {
		end := i + r.blockSize
		if end > len(asciiCodes) {
			end = len(asciiCodes)
		}
		block := append([]int{}, asciiCodes[i:end]...)
		for len(block) < r.blockSize {
			block = append([]int{0}, block...)
		}
		blocks = append(blocks, block)
	}
	return blocks
}

func (r *RSA) blockToNumber(block []int) *big.Int {
	number := big.NewInt(0)
	for _, ascii := range block {
		number.Mul(number, big.NewInt(int64(r.codeBaseByte)))
		number.Add(number, big.NewInt(int64(ascii)))
	}
	return number
}

func (r *RSA) numberToBlock(number *big.Int) []int {
	tmp := new(big.Int).Set(number)
	block := make([]int, 0, r.blockSize)
	b256 := big.NewInt(int64(r.codeBaseByte))
	zero := big.NewInt(0)

	for i := 0; i < r.blockSize; i++ {
		if tmp.Cmp(zero) == 0 {
			block = append([]int{0}, block...)
			continue
		}
		mod := new(big.Int)
		tmp.DivMod(tmp, b256, mod)
		block = append([]int{int(mod.Int64())}, block...)
	}
	for len(block) > 1 && block[0] == 0 {
		block = block[1:]
	}
	return block
}

func generateSizedPrimeDecimal(digits int) *big.Int {
	low := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits-1)), nil)
	high := new(big.Int).Sub(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil), big.NewInt(1))

	for {
		n, err := randIntRange(low, high)
		if err != nil {
			panic(err)
		}
		if n.Bit(0) == 0 {
			n.Add(n, big.NewInt(1))
		}
		for n.Cmp(high) <= 0 {
			if n.ProbablyPrime(millerRabinIter) {
				return n
			}
			n.Add(n, big.NewInt(2))
		}
	}
}

func randIntBelow(max *big.Int) (*big.Int, error) {
	n, err := cryptoRand.Int(cryptoRand.Reader, max)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func randIntRange(min, max *big.Int) (*big.Int, error) {
	span := new(big.Int).Sub(max, min)
	span.Add(span, big.NewInt(1))
	r, err := cryptoRand.Int(cryptoRand.Reader, span)
	if err != nil {
		return nil, err
	}
	r.Add(r, min)
	return r, nil
}

const indexHTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<style>
  body { font-family: Arial, sans-serif; max-width: 800px; margin: 20px auto; }
  textarea { width: 100%; box-sizing: border-box; }
  button { margin-right: 8px; margin-top: 8px; padding: 8px 12px; }
  pre { background: #f7f7f7; padding: 10px; white-space: pre-wrap; }
</style>
</head>
<body>
  <h2>ABASR(S)A Шифрование (веб)</h2>
  <label>Поле для ввода</label>
  <textarea id="editor" rows="4"></textarea><br>
  <button id="encryptBtn">Зашифровать</button>
  <button id="decryptBtn">Расшифровать</button>

  <h3>Результат</h3>
  <pre id="result" readonly></pre>

<script>
async function postJSON(url, data){
  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  });
  return resp.json();
}

document.getElementById('encryptBtn').addEventListener('click', async () => {
  const text = document.getElementById('editor').value;
  const res = await postJSON('/encrypt', { text });
  if(res.error){
    document.getElementById('result').innerText = "Ошибка: " + res.error;
    return;
  }
  document.getElementById('result').innerText = res.result;
});

document.getElementById('decryptBtn').addEventListener('click', async () => {
  const text = document.getElementById('editor').value;
  const res = await postJSON('/decrypt', { text });
  if(res.error){
    document.getElementById('result').innerText = "Ошибка: " + res.error;
    return;
  }
  document.getElementById('result').innerText = res.result;
});

</script>
</body>
</html>
`
