package main
import ("bytes";"os";"testing";"compress/gzip";"github.com/klauspost/compress/zstd";"github.com/pierrec/lz4/v4";"fmt")
func data(n int) []byte { b,_:=os.ReadFile(os.Getenv("SRC")); return b[20000:20000+n] }
func Benchmark(b *testing.B){
 for _,n:=range []int{2048,16384,131072}{
  d:=data(n)
  enc,_:=zstd.NewWriter(nil,zstd.WithEncoderConcurrency(1)); dec,_:=zstd.NewReader(nil,zstd.WithDecoderConcurrency(1))
  z:=enc.EncodeAll(d,nil); l:=make([]byte,lz4.CompressBlockBound(n)); var c lz4.Compressor; ln,_:=c.CompressBlock(d,l); hc:=make([]byte,lz4.CompressBlockBound(n)); h:=lz4.CompressorHC{Level:lz4.Level9}; hn,_:=h.CompressBlock(d,hc)
  var gb bytes.Buffer; gw:=gzip.NewWriter(&gb); gw.Write(d); gw.Close()
  fmt.Printf("SIZE n=%d zstd=%d lz4=%d lz4hc=%d gzip=%d\n",n,len(z),ln,hn,gb.Len())
  out:=make([]byte,n)
  b.Run(fmt.Sprintf("zstd-enc-%d",n),func(b *testing.B){b.SetBytes(int64(n));for i:=0;i<b.N;i++{z=enc.EncodeAll(d,z[:0])}})
  b.Run(fmt.Sprintf("lz4-enc-%d",n),func(b *testing.B){b.SetBytes(int64(n));for i:=0;i<b.N;i++{c.CompressBlock(d,l)}})
  b.Run(fmt.Sprintf("gzip-enc-%d",n),func(b *testing.B){b.SetBytes(int64(n));for i:=0;i<b.N;i++{gb.Reset();gw.Reset(&gb);gw.Write(d);gw.Close()}})
  b.Run(fmt.Sprintf("zstd-dec-%d",n),func(b *testing.B){b.SetBytes(int64(n));for i:=0;i<b.N;i++{out,_=dec.DecodeAll(z,out[:0])}})
  l2:=append([]byte{},l[:ln]...); o2:=make([]byte,n)
  b.Run(fmt.Sprintf("lz4-dec-%d",n),func(b *testing.B){b.SetBytes(int64(n));for i:=0;i<b.N;i++{lz4.UncompressBlock(l2,o2)}})
 }}
