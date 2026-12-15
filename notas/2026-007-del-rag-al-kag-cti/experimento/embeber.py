"""Embebe los fragmentos con un modelo local (fastembed, BAAI/bge-small-en-v1.5, ONNX en CPU) y guarda la matriz normalizada."""
import json,sys,numpy as np
from fastembed import TextEmbedding
F=json.load(open(sys.argv[1])); SAL=sys.argv[2]
m=TextEmbedding('BAAI/bge-small-en-v1.5',threads=4)
X=np.array(list(m.embed([f['texto'] for f in F],batch_size=64)),dtype=np.float32)
X/=np.linalg.norm(X,axis=1,keepdims=True); np.save(SAL,X); print(X.shape)
