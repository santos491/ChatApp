#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from rag_engine import RAGEngine
import uuid

# Test the RAG engine
engine = RAGEngine()
conversation_id = f"test_{uuid.uuid4()}"

print("[TEST] Testing chat with 'hola soy randy'...")
try:
    response_parts = []
    count = 0
    for chunk in engine.query_stream("hola soy randy", conversation_id):
        count += 1
        chunk_type = chunk.get('type', '?')
        if chunk_type == 'token':
            response_parts.append(chunk['content'])
            print(f"Token #{count}: {chunk['content'][:50]}")
        else:
            print(f"Phase #{count}: {chunk_type}")
        
        if count > 100:  # Safety limit
            break
    
    full_response = "".join(response_parts)
    print(f"\n[OK] Success! Total tokens: {len(response_parts)}")
    print(f"Response preview: {full_response[:200]}")
except Exception as e:
    print(f"[ERROR] {e}")
    import traceback
    traceback.print_exc()
