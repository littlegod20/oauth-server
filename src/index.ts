import express, { NextFunction, Request, Response } from 'express'
import router from './routes/auth.routes'
import { connectDB } from './config/db'
import {config} from 'dotenv'

config()


const createApp = async ()=>{
    const app = express()

    app.use(express.json())
    app.use(express.urlencoded({extended: true}))

    await connectDB()

    app.use('/api/v1', router)

    app.use((err:Error ,req:Request, res:Response, next:NextFunction)=>{
        if(err){
            console.log('An error occured', err)
            res.status(500).json({message: 'Something unexpected happened', error: err})
        }
    })
    
    app.listen(3000, ()=>{
        console.log('Server is listening on port 3000')
    })
}

createApp()