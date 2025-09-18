import uvicorn

if __name__ == "__main__":
    uvicorn.run(
    'app.main:app', port=443, host='0.0.0.0',
        reload=True,
        ssl_keyfile='./cert/server.key',
        ssl_certfile='./cert/server.cert')
