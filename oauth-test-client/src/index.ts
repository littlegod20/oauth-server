import express, { NextFunction, Request, Response } from 'express'
import router from './routes/client.routes'
import {config} from 'dotenv'

config()

const createApp = () => {
    const app = express()

    app.use(express.json())
    app.use(express.urlencoded({extended:true}))

    // route middleware
    app.use('/', router)

    app.use((err:Error, req:Request, res:Response, next:NextFunction)=>{
        res.status(500).json({message:"Something unexpected occured"})
    })

    app.listen(4000, ()=>{
        console.log('Server listening on port 4000')
    })
}

createApp()